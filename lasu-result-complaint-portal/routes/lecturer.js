import express from "express";
import pool from "../db.js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { authenticateToken } from "../middleware/authMiddleware.js";

const router = express.Router();
const JWT_SECRET = process.env.JWT_SECRET;
const TOKEN_EXPIRATION = "6h";

/* ============================================================
   HELPER: Generate JWT for Lecturer
============================================================ */
const generateLecturerToken = (lecturer) => {
    return jwt.sign(
        {
            id: lecturer.staff_number,
            role_type: lecturer.role_type,
            title: lecturer.title,
            surname: lecturer.last_name,
            department: lecturer.department,
            faculty: lecturer.faculty,
            userType: "lecturer"
        },
        JWT_SECRET,
        { expiresIn: TOKEN_EXPIRATION }
    );
};

/* ============================================================
   LECTURER LOGIN
============================================================ */
router.post("/login", async (req, res) => {
    const { staff_number, password } = req.body;

    if (!staff_number || !password) {
        return res.status(400).json({
            success: false,
            message: "Staff Number and Password are required."
        });
    }

    try {
        const result = await pool.query(
            `SELECT * FROM lecturer WHERE staff_number = $1`,
            [staff_number]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: "Lecturer not found."
            });
        }

        const lecturer = result.rows[0];

        const validPassword = await bcrypt.compare(password, lecturer.password);

        if (!validPassword) {
            return res.status(401).json({
                success: false,
                message: "Incorrect Password."
            });
        }

        const token = generateLecturerToken(lecturer);

        return res.status(200).json({
            success: true,
            message: "Login successful.",
            token,
            user: {
                staff_number: lecturer.staff_number,
                title: lecturer.title,
                surname: lecturer.last_name,
                role_type: lecturer.role_type,
                department: lecturer.department,
                faculty: lecturer.faculty,
                userType: "lecturer"
            }
        });
    } catch (err) {
        console.error("Lecturer login error:", err);
        res.status(500).json({ success: false, message: "Server error during login." });
    }
});

/* ============================================================
   LECTURER DASHBOARD (Protected Route)
============================================================ */
router.get("/dashboard", authenticateToken, async (req, res) => {
    try {
        const { role_type, department } = req.user;

        // Load complaints for the department
        const complaintsQuery = await pool.query(
            `SELECT * FROM complaints 
             WHERE department = $1 
             ORDER BY created_at DESC`,
            [department]
        );

        const complaints = complaintsQuery.rows;

        // Flagged courses (Level Adviser only)
        let flaggedCourses = [];
        if (role_type === "level_adviser") {
            const flaggedQuery = await pool.query(
                `SELECT course_code, course_title, session, semester, COUNT(*) AS complaint_count
                 FROM complaints 
                 WHERE department = $1 
                 GROUP BY course_code, course_title, session, semester
                 HAVING COUNT(*) >= 3`,
                [department]
            );
            flaggedCourses = flaggedQuery.rows;
        }

        // Notifications sample (customize later)
        const notifications = [
            { title: "Maintenance", message: "Portal maintenance at 12:00am" }
        ];

        res.json({
            success: true,
            complaints,
            flaggedCourses,
            notifications,
            user: req.user
        });

    } catch (err) {
        console.error("Dashboard loading error:", err);
        res.status(500).json({ message: "Server error loading dashboard." });
    }
});

export default router;
