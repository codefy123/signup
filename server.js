// 1. Import necessary modules
const express = require('express');
const bcrypt = require('bcrypt');
const fs = require('fs').promises;
const path = require('path');

// 2. Initialize Express app
const app = express();
const PORT = 3000;
const USERS_FILE = path.join(__dirname, 'users.json');

// 3. Middleware
app.use(express.json());
app.use(express.static(__dirname));

// --- Helper Functions to Read/Write Users "Database" ---
async function readUsers() {
    try {
        const data = await fs.readFile(USERS_FILE, 'utf8');
        return JSON.parse(data);
    } catch (error) {
        if (error.code === 'ENOENT') {
            return [];
        }
        throw error;
    }
}

async function writeUsers(users) {
    await fs.writeFile(USERS_FILE, JSON.stringify(users, null, 2));
}

// 4. API Routes

// --- Signup Route ---
app.post('/signup', async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) {
            return res.status(400).json({ message: 'Username and password are required.' });
        }
        const users = await readUsers();
        if (users.some(user => user.username === username)) {
            return res.status(400).json({ message: 'Username already taken.' });
        }
        const hashedPassword = await bcrypt.hash(password, 10);
        users.push({ username, password: hashedPassword });
        await writeUsers(users);
        res.status(201).json({ message: 'User created successfully! You can now log in.' });
    } catch (error) {
        res.status(500).json({ message: 'Server error during signup.' });
    }
});

// --- Login Route ---
app.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) {
            return res.status(400).json({ message: 'Username and password are required.' });
        }
        const users = await readUsers();
        const user = users.find(u => u.username === username);
        if (!user) {
            return res.status(400).json({ message: 'Invalid username or password.' });
        }
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: 'Invalid username or password.' });
        }
        // On success, send back a success message AND the username
        res.status(200).json({ message: 'Login successful!', username: user.username });
    } catch (error) {
        res.status(500).json({ message: 'Server error during login.' });
    }
});

// --- NEW ROUTE for the dashboard ---
app.get('/dashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'dashboard.html'));
});

// --- Root route to serve the main login page ---
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// 5. Start the server
app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
});