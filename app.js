const express = require('express');
const serverless = require('serverless-http');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { z } = require('zod');
const { DynamoDBClient } = require('@aws-sdk/client-dynamodb');
const { DynamoDBDocumentClient, PutCommand } = require('@aws-sdk/lib-dynamodb');

const client = new DynamoDBClient({});
const dynamoDB = DynamoDBDocumentClient.from(client);

const app = express();
app.use(express.json());

const TABLE_NAME = process.env.TABLE_NAME;
const JWT_SECRET = process.env.JWT_SECRET;

// --- DEBUG LOGGING ---
console.log("Lambda Initializing...");
console.log("TABLE_NAME status:", TABLE_NAME ? "Loaded" : "MISSING");
console.log("JWT_SECRET status:", JWT_SECRET ? "Loaded" : "MISSING");

if (!TABLE_NAME || !JWT_SECRET) {
  console.error("Initialization Failed due to missing Env Variables");
}

const registerSchema = z.object({
  id: z.string().min(3),
  email: z.string().email(),
  password: z.string().min(8),
  name: z.string().optional()
});

const sanitize = ({ passwordHash, ...rest }) => rest;

// Helper registration logic to reuse across routes
async function handleRegistration(req, res, next) {
  try {
    console.log("Incoming request body:", JSON.stringify(req.body));
    
    const { id, email, password, name } = req.body;
    const validatedData = registerSchema.parse({ id, email, password, name });

    const passwordHash = await bcrypt.hash(password, 12);

    const newUser = {
      id, // Double check your table schema if this needs to be userId!
      email,
      passwordHash,
      name: name || "",
      createdAt: new Date().toISOString()
    };

    console.log("Attempting DynamoDB PutItem into table:", TABLE_NAME);
    await dynamoDB.send(new PutCommand({
      TableName: TABLE_NAME,
      Item: newUser,
      ConditionExpression: "attribute_not_exists(id)" // Or attribute_not_exists(userId)
    }));

    console.log("DynamoDB Write Successful");
    res.status(201).json({ message: "User registered successfully", user: sanitize(newUser) });
  } catch (error) {
    console.error("Error caught in handler:", error);
    if (error.name === "ConditionalCheckFailedException") {
      return res.status(400).json({ error: "User already exists" });
    }
    next(error);
  }
}

// Map BOTH paths to account for API Gateway Stage stripping
app.post('/register', handleRegistration);
app.post('/', handleRegistration); 


// 2. POST /login – Authenticate user and generate token
app.post('/login', async (req, res, next) => {
  try {
    const validatedData = loginSchema.parse(req.body);
    const { id, password } = validatedData;

    const result = await dynamoDB.send(new GetCommand({
      TableName: TABLE_NAME,
      Key: { userId: id }
    }));

    const user = result.Item;
    if (!user) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const isMatch = await bcrypt.compare(password, user.passwordHash);
    if (!isMatch) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: TOKEN_TTL });
    res.json({ token, user: sanitize(user) });
  } catch (error) {
    next(error);
  }
});

// 3. GET /users – Fetch all users (Protected)
app.get('/users', authenticate, async (req, res, next) => {
  try {
    const { limit = "20", nextKey } = req.query;

    // LINE CHANGED: Replaced infinite full table scan with structured pagination and attribute projection
    const scanParams = {
      TableName: TABLE_NAME,
      Limit: parseInt(limit, 10),
      ProjectionExpression: "userId, email, #n, createdAt",
      ExpressionAttributeNames: { "#n": "name" }
    };

    if (nextKey) {
      scanParams.ExclusiveStartKey = JSON.parse(Buffer.from(nextKey, 'base64').toString('ascii'));
    }

    const result = await dynamoDB.send(new ScanCommand(scanParams));
    const sanitizedUsers = result.Items.map(user => sanitize(user));
    
    const response = { users: sanitizedUsers };
    if (result.LastEvaluatedKey) {
      response.nextKey = Buffer.from(JSON.stringify(result.LastEvaluatedKey)).toString('base64');
    }

    res.json(response);
  } catch (error) {
    next(error);
  }
});

// 4. GET /users/{id} – Fetch user by ID (Protected)
app.get('/users/:id', authenticate, async (req, res, next) => {
  try {
    const { id } = req.params;
    const result = await dynamoDB.send(new GetCommand({
      TableName: TABLE_NAME,
      Key: { userId: id }
    }));

    if (!result.Item) {
      return res.status(404).json({ error: "User not found" });
    }

    res.json(sanitize(result.Item));
  } catch (error) {
    next(error);
  }
});

// 5. PUT /users/{id} – Update user details (Protected)
app.put('/users/:id', authenticate, async (req, res, next) => {
  try {
    const { id } = req.params;
    const { name, email } = req.body;

    if (!name && !email) {
      return res.status(400).json({ error: "Nothing to update" });
    }

    // Build modern SDK update expression dynamically
    let updateExpression = "set";
    let expressionAttributeNames = {};
    let expressionAttributeValues = {};

    if (name) {
      updateExpression += " #n = :name,";
      expressionAttributeNames["#n"] = "name";
      expressionAttributeValues[":name"] = name;
    }
    if (email) {
      updateExpression += " #e = :email,";
      expressionAttributeNames["#e"] = "email";
      expressionAttributeValues[":email"] = email;
    }

    // Remove trailing comma
    updateExpression = updateExpression.slice(0, -1);

    const result = await dynamoDB.send(new UpdateCommand({
      TableName: TABLE_NAME,
      Key: { userId: id },
      UpdateExpression: updateExpression,
      ExpressionAttributeNames: expressionAttributeNames,
      ExpressionAttributeValues: expressionAttributeValues,
      ReturnValues: "ALL_NEW"
    }));

    res.json({ message: "User updated successfully", user: sanitize(result.Attributes) });
  } catch (error) {
    next(error);
  }
});

// 6. DELETE /users/{id} – Delete user (Protected)
app.delete('/users/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    await dynamoDB.send(new DeleteCommand({
      TableName: TABLE_NAME,
      Key: { userId: id }
    }));

    res.json({ message: `User with ID ${id} deleted successfully` });
  } catch (error) {
    next(error);
  }
});

// Global Error Handler Middleware
app.use((err, req, res, next) => {
  console.error("Caught Error:", err);

  // Handle Zod Validation Errors gracefully
  if (err instanceof z.ZodError) {
    return res.status(400).json({
      error: "Validation Failed",
      details: err.errors.map(e => ({ field: e.path.join('.'), message: e.message }))
    });
  }

  // Handle everything else
  res.status(err.status || 500).json({
    error: err.message || "Internal Server Error"
  });
});

// Export handler for AWS Lambda / Serverless environments
module.exports.handler = serverless(app);