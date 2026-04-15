# init_db.py - Database Setup Script for PhishNetra

import mysql.connector

schema = """
CREATE DATABASE IF NOT EXISTS phishnetra_db;
USE phishnetra_db;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    is_admin TINYINT(1) DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS url_registry (
    url_id INT AUTO_INCREMENT PRIMARY KEY,
    url_string VARCHAR(1000) NOT NULL,
    status VARCHAR(50) DEFAULT 'Scanned'
);

CREATE TABLE IF NOT EXISTS scan_history (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    url_id INT,
    verdict VARCHAR(20) NOT NULL,
    confidence FLOAT,
    date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (url_id) REFERENCES url_registry(url_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS blacklist (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url_string VARCHAR(750) NOT NULL UNIQUE,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    reason VARCHAR(255) DEFAULT 'Known malicious URL'
);
"""

def setup_database():
    try:
        conn = mysql.connector.connect(
            host="localhost",
            user="root",
            password="1234"
        )

        cursor = conn.cursor()
        
        for statement in schema.split(';'):
            if statement.strip():
                cursor.execute(statement)
                
        conn.commit()
        print("Database `phishnetra_db` and tables created successfully!")
        
    except mysql.connector.Error as err:
        print(f"Error connecting or creating database: {err}")
    finally:
        if 'cursor' in locals() and cursor is not None:
             cursor.close()
        if 'conn' in locals() and conn.is_connected():
            conn.close()

if __name__ == "__main__":
    setup_database()
