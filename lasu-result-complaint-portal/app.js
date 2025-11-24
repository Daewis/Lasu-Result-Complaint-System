import express from 'express';
import pool from './db.js'
import 'dotenv/config';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';



import AuthRoute from './routes/auth.js';
import LecturerRoute from './routes/lecturer.js';
import { authenticateToken } from './middleware/authMiddleware.js';

const app = express();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// -----------------------------------------
// ✅ 1. REQUIRED MIDDLEWARE (Must come FIRST)
// -----------------------------------------
app.use(cors());
app.use(express.json()); // <--- FIX #1
app.use(express.urlencoded({ extended: true })); // <--- FIX #2

// -----------------------------------------
// ✅ 2. STATIC FILES
// -----------------------------------------
app.use(express.static(path.join(__dirname, 'public')));

// -----------------------------------------
// ✅ 3. ROUTES (Must come AFTER json() middleware)
// -----------------------------------------
app.use('/auth', AuthRoute);
app.use('/lecturer', LecturerRoute);

// Root route
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'welcome.html'));
});

const PORT = process.env.PORT;



 app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
      console.log('Environment:', process.env.NODE_ENV || 'development');
    });