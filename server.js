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
// We get these from Render's Environment Variables for security
const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_KEY;

// Check if the variables are loaded correctly
if (!supabaseUrl || !supabaseKey) {
  console.error("CRITICAL ERROR: Supabase URL or Key is not defined. Make sure to set environment variables on Render.");
  process.exit(1); // Stop the server if secrets aren't set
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

        const { data: existingUser } = await supabase
            .from('users')
            .select('username')
            .eq('username', username)
            .single();

        if (existingUser) {
            return res.status(400).json({ message: 'Username already taken.' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const { error: insertError } = await supabase
            .from('users')
            .insert([{ username, password: hashedPassword }]);

        if (insertError) throw insertError;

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

        const { data: user, error } = await supabase
            .from('users')
            .select('*')
            .eq('username', username)
            .single();

        if (error || !user) {
            return res.status(400).json({ message: 'Invalid username or password.' });
        }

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


// --- Page Serving Routes ---
app.get('/dashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'dashboard.html'));
});

// Your index.html redirects to '/dashboard.html', so let's handle that explicitly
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

