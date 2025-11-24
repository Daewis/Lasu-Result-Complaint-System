import pg from 'pg';
import dotenv from 'dotenv';
dotenv.config();
const { Pool } = pg;


const pool = new Pool({
    database: "LASU RESULT COMPLAINT PORTAL", 
    user: "postgres",
    port: 5432,
    password: "Abokunwa20" 
});


pool.query('SELECT NOW()', (err, result) => {
  if (err) {
    console.error('Database connection error:', err);
  } else {
    console.log('Database connected successfully (from db.js):', result.rows[0].now);
  }
});

export default pool; 



