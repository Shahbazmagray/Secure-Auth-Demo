const express = require('express');
const validator = require('validator');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');

const app = express();

app.use(express.json());
app.use(helmet());

const users = [];

// Home Route
app.get('/', (req, res) => {
    res.send('Secure Authentication Demo Running');
});

// Signup Route
app.post('/signup', async (req, res) => {

    const { email, password } = req.body;

    // Validate Email
    if (!validator.isEmail(email)) {
        return res.status(400).send('Invalid email');
    }

    // Validate Password Length
    if (!validator.isLength(password, { min: 6 })) {
        return res.status(400).send('Password must be at least 6 characters');
    }

    // Hash Password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Save User
    users.push({
        email,
        password: hashedPassword
    });

    res.send('User registered successfully');
});

// Login Route
app.post('/login', async (req, res) => {

    const { email, password } = req.body;

    // Find User
    const user = users.find(u => u.email === email);

    if (!user) {
        return res.status(400).send('User not found');
    }

    // Compare Password
    const validPassword = await bcrypt.compare(password, user.password);

    if (!validPassword) {
        return res.status(400).send('Invalid password');
    }

    // Create JWT Token
    const token = jwt.sign(
        { email: user.email },
        'your-secret-key',
        { expiresIn: '1h' }
    );

    res.send({
        message: 'Login successful',
        token: token
    });
});

// Start Server
app.listen(3000, () => {
    console.log('Server running on http://localhost:3000');
});
