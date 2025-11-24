import express from 'express';
import pool from '../db.js';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken'; 


const router = express.Router();

// --- Configuration ---
// IMPORTANT: Use a strong, secret key and store it securely (e.g., in .env)
const JWT_SECRET = process.env.JWT_SECRET;
const TOKEN_EXPIRATION = '1h';

/**
 * Generates a JSON Web Token (JWT) for the authenticated user.
 * The payload is used to quickly identify the user on subsequent requests.
 */
const generateAccessToken = (user) => {
    return jwt.sign(
        { 
            id: user.matric_number, // Use matric_number as the unique identifier
            role: user.role_type || 'student', // Default to student if role not explicitly fetched
            // Include other non-sensitive data needed for quick access
            first_name: user.first_name,
            last_name: user.last_name,
            email: user.email,
        },
        JWT_SECRET,
        { expiresIn: TOKEN_EXPIRATION }
    );
};

// ======================================================================
//                              REGISTER ROUTE
// ======================================================================

router.post("/register", async (req, res) => {
    const {
        first_name, 
        middle_name, 
        last_name, 
        matric_number, 
        department, 
        faculty, 
        level,
        email, 
        password, 
        confirm_password
    } = req.body;

    // Validation
    if (!first_name || !last_name || !matric_number || !department || !faculty || !level || !email || !password || !confirm_password) {
        console.log("All fields must be filled");
        return res.status(400).json({ success: false, message: "All required fields must be filled." });
    }

    if (password !== confirm_password) {
        return res.status(400).json({ success: false, message: "Password and Confirm Password must match." });
    }

    if (password.length < 6) {
        return res.status(400).json({ success: false, message: "Password should be at least 6 characters." });
    }

    let client;

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        client = await pool.connect();
        await client.query("BEGIN");

        // Check duplicates
        const existingUser = await client.query(
            `SELECT matric_number FROM student 
             WHERE email = $1 OR matric_number = $2`,
            [email, matric_number]
        );

        if (existingUser.rows.length > 0) {
            await client.query("ROLLBACK");
            return res.status(409).json({ success: false, message: "Email or Matric Number already registered." });
        }

        // Insert new student
        const result = await client.query(
            `INSERT INTO student (
                 first_name, middle_name, last_name, matric_number, department, faculty, level,
                 email, password
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            RETURNING matric_number`,
            [
                first_name,
                middle_name,
                last_name,
                matric_number,
                department,
                faculty,
                level,
                email,
                hashedPassword
            ]
        );

        const insertedMatricNumber = result.rows[0].matric_number;

        await client.query("COMMIT");

        res.status(201).json({
            success: true,
            message: "Registration successful!"
        });

    } catch (error) {
        if (client) await client.query("ROLLBACK");
        console.error("Registration error:", error);
        res.status(500).json({ success: false, message: "Internal server error during registration." });
    } finally {
        if (client) client.release();
    }
});


router.post("/registerLecturer", async (req, res) => {
    const {
        first_name, 
        middle_name, 
        last_name, 
        title,
        role_type,
        staff_number, 
        department, 
        faculty, 
        level,
        email, 
        password, 
        confirm_password
    } = req.body;

    // Validation
    if (!first_name || !middle_name || !last_name || !title || !role_type || !staff_number|| !department || !faculty || !level || !email || !password || !confirm_password) {
        console.log("All fields must be filled");
        return res.status(400).json({ success: false, message: "All required fields must be filled." });
    }

    if (password !== confirm_password) {
        return res.status(400).json({ success: false, message: "Password and Confirm Password must match." });
    }

    if (password.length < 6) {
        return res.status(400).json({ success: false, message: "Password should be at least 6 characters." });
    }

    let client;

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        client = await pool.connect();
        await client.query("BEGIN");

        // Check duplicates
        const existingUser = await client.query(
            `SELECT staff_number FROM lecturer 
             WHERE email = $1 OR staff_number = $2`,
            [email, staff_number]
        );

        if (existingUser.rows.length > 0) {
            await client.query("ROLLBACK");
            return res.status(409).json({ success: false, message: "Email or Staff Number already registered." });
        }

        // Insert new student
        const result = await client.query(
            `INSERT INTO lecturer (
                 first_name, middle_name, last_name, title, role_type, staff_number, department, faculty, level,
                 email, password
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING staff_number`,
            [
                first_name,
                middle_name,
                last_name,
                title,
                role_type,
                staff_number,
                department,
                faculty,
                level,
                email,
                hashedPassword
            ]
        );

        const insertedStaffNumber = result.rows[0].staff_number;

        await client.query("COMMIT");

        res.status(201).json({
            success: true,
            message: "Registration successful!."
        });

    } catch (error) {
        if (client) await client.query("ROLLBACK");
        console.error("Registration error:", error);
        res.status(500).json({ success: false, message: "Internal server error during registration." });
    } finally {
        if (client) client.release();
    }
});



// ======================================================================
//                               LOGIN ROUTE
// ======================================================================

router.post('/login', async (req, res) => {
    const { matric_number, password } = req.body;

    if (!matric_number || !password) {
        return res.status(400).json({ success: false, message: 'Matric number and password are required.' });
    }

    let client;
    try {
        client = await pool.connect();
        let authenticatedUser = null;
        let userRole = null;
        let userId = null;

        // --- 2. Try Student login ---
        if (!authenticatedUser) {
            // Fetch all necessary fields for the JWT payload from the 'students' table
            const studentQuery = await client.query(
                `SELECT matric_number, password, first_name, middle_name, last_name, email
                 FROM student
                 WHERE matric_number = $1`,
                [matric_number]
            );

            if (studentQuery.rows.length > 0) {
                const student = studentQuery.rows[0];
                
                // Compare the plain text password with the hashed password from the DB
                const match = await bcrypt.compare(password, student.password);
                
                if (match) {
                    authenticatedUser = student;
                    userRole = 'student';
                    userId = student.matric_number;
                }
            }
        }

        // --- 3. No match found ---
        if (!authenticatedUser) {
            return res.status(401).json({ success: false, message: 'Invalid Matric Number or Password.' });
        }

      
        
        // Ensure user object has the necessary fields for token generation
        authenticatedUser.role_type = userRole; 

        const token = generateAccessToken(authenticatedUser);

        // Send the token and user data back to the client
        res.status(200).json({
            success: true,
            message: 'Login successful!',
            // The client should store this token (e.g., in localStorage or secure cookies)
            token: token, 
            user: {
                id: userId,
                email: authenticatedUser.email,
                role: userRole,
                first_name: authenticatedUser.first_name,
                last_name: authenticatedUser.last_name
            }
        });

    } catch (err) {
        console.error('[LOGIN ERROR]', err);
        res.status(500).json({ success: false, message: 'Internal server error during login.' });
    } finally {
        if (client) client.release();
    }
});

router.post('/loginLecturer', async (req, res) => {
    const { staff_number, password } = req.body;

    if (!staff_number || !password) {
        return res.status(400).json({ success: false, message: 'Staff number and password are required.' });
    }

    let client;
    try {
        client = await pool.connect();
        let authenticatedUser = null;
        let userRole = null;
        let userId = null;

        // --- 1. Try Lecturer/Admin login ---
        
         if (!authenticatedUser) {
        const lecturerQuery = await client.query(
            'SELECT staff_number, password, role_type, first_name, last_name, email FROM lecturer WHERE staff_number = $1',
            [staff_number] 
        );

        if (lecturerQuery.rows.length > 0) {
            const lecturer = lecturerQuery.rows[0];
            const match = await bcrypt.compare(password, lecturer.password);
            
            if (match) {
                authenticatedUser = lecturer;
                userRole = lecturer.role_type;
                userId = lecturer.staff_number;
            }
        }
    }


        // --- 3. No match found ---
        if (!authenticatedUser) {
            return res.status(401).json({ success: false, message: 'Invalid Staff Number or Password.' });
        }

        // Ensure user object has the necessary fields for token generation
        authenticatedUser.role_type = userRole; 

        const token = generateAccessToken(authenticatedUser);

        // Send the token and user data back to the client
        res.status(200).json({
            success: true,
            message: 'Login successful!',
            // The client should store this token (e.g., in localStorage or secure cookies)
            token: token, 
            user: {
                id: userId,
                email: authenticatedUser.email,
                role: userRole,
                first_name: authenticatedUser.first_name,
                last_name: authenticatedUser.last_name
            }
        });

    } catch (err) {
        console.error('[LOGIN ERROR]', err);
        res.status(500).json({ success: false, message: 'Internal server error during login.' });
    } finally {
        if (client) client.release();
    }
});

// A placeholder for a verification route that uses the JWT
router.get('/verify', (req, res) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) {
        return res.status(401).json({ message: 'Authentication required.' });
    }

    const token = authHeader.split(' ')[1]; // Assuming format 'Bearer <token>'

    try {
        const user = jwt.verify(token, JWT_SECRET);
        // Token is valid, return user details
        res.json({ success: true, user: user });
    } catch (err) {
        // Token is expired, invalid, or malformed
        res.status(403).json({ success: false, message: 'Invalid or expired token.' });
    }
});

export default router;

/*
```

3. Client-Side JWT Handling (What to do in your HTML/JS)

Since you are using JWT, your client-side JavaScript from the login page needs a crucial update: **it must store the returned JWT token** and use it for all future authenticated requests.

In your `studentLogin.html`'s `<script>` block, change the success handler from this:

```javascript
    if (response.ok && result.success) {
      alert("Login successful! Redirecting to dashboard...");
      // Redirect
      window.location.href = "/studentDashboard.html";
    }
```

To this (using a simple utility for storing the token, which replaces your old `localStorage` commented code):

```javascript
    // Update the success handler in your HTML file
    if (response.ok && result.success) {
      // 1. Store the JWT token
      localStorage.setItem("authToken", result.token); 
      localStorage.setItem("lasuPortalUser", JSON.stringify(result.user));

      alert("Login successful! Redirecting to dashboard...");
      
      // 2. Redirect
      window.location.href = "/studentDashboard.html";
    } else {
      showModal('Login Failed', result.message || "Login failed. Please check your credentials.");
    }
      **/