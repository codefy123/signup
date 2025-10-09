// 1. Import necessary modules
const express = require('express');
const bcrypt = require('bcrypt');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');

// 2. Initialize Express app
const app = express();
// Render sets a PORT environment variable, so we should use it
const PORT = process.env.PORT || 3000;

// --- SUPABASE SETUP ---
// We will get these from Render's Environment Variables, NOT hardcoded.
const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_KEY;

// Check if the variables are loaded
if (!supabaseUrl || !supabaseKey) {
  console.error("Supabase URL or Key is not defined. Make sure to set environment variables.");
  process.exit(1); // Exit the process if secrets are not set
}

const supabase = createClient(supabaseUrl, supabaseKey);


// 3. Middleware
app.use(express.json()); // To parse JSON bodies
app.use(express.static(__dirname)); // To serve static files

// 4. API Routes

// --- Signup Route ---
app.post('/signup', async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({ message: 'Username and password are required.' });
        }

        // Check if user already exists in Supabase
        const { data: existingUser, error: selectError } = await supabase
            .from('users')
            .select('username')
            .eq('username', username)
            .single();

        if (existingUser) {
            return res.status(400).json({ message: 'Username already taken.' });
        }

        // Hash the password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Add new user to the 'users' table in Supabase
        const { error: insertError } = await supabase
            .from('users')
            .insert([{ username, password: hashedPassword }]);

        if (insertError) {
            throw insertError; // Let the catch block handle it
        }

        res.status(201).json({ message: 'User created successfully! You can now log in.' });

    } catch (error) {
        console.error('Error during signup:', error.message);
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

        // Find the user in Supabase
        const { data: user, error } = await supabase
            .from('users')
            .select('*')
            .eq('username', username)
            .single();

        if (error || !user) {
            return res.status(400).json({ message: 'Invalid username or password.' });
        }

        // Compare submitted password with stored hashed password
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: 'Invalid username or password.' });
        }

        res.status(200).json({ message: 'Login successful!', username: user.username });

    } catch (error) {
        console.error('Error during login:', error.message);
        res.status(500).json({ message: 'Server error during login.' });
    }
});


// --- Page Serving Routes (No changes) ---
app.get('/dashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'dashboard.html'));
});

// IMPORTANT: The redirect in your index.html goes to '/dashboard.html',
// so we need a route for that, not just '/dashboard'.
app.get('/dashboard.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'dashboard.html'));
});

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});


// 5. Start the server
app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});

