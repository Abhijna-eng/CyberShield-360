-- CyberShield 360 MySQL Database Schema
-- Compatible with MySQL 8.0+ (utf8mb4)

CREATE DATABASE IF NOT EXISTS cybershield360
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE cybershield360;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  full_name VARCHAR(120) NOT NULL,
  email VARCHAR(191) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_history (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  scan_type VARCHAR(32) NOT NULL,
  target_summary VARCHAR(255) NOT NULL,
  risk_score INT NOT NULL DEFAULT 0,
  risk_level VARCHAR(16) NOT NULL,
  reference_id INT NULL,
  analysis_source VARCHAR(40) NOT NULL DEFAULT 'heuristic',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_scan_user_created (user_id, created_at),
  INDEX idx_scan_type (scan_type),
  INDEX idx_scan_risk (risk_level),
  CONSTRAINT fk_scan_history_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scam_message_analysis (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  input_type VARCHAR(24) NOT NULL DEFAULT 'text',
  original_text TEXT NOT NULL,
  extracted_text TEXT NULL,
  image_filename VARCHAR(255) NULL,
  risk_score INT NOT NULL DEFAULT 0,
  risk_level VARCHAR(16) NOT NULL,
  indicators_json TEXT NOT NULL,
  reasons_json TEXT NOT NULL,
  recommendations_json TEXT NOT NULL,
  summary TEXT NOT NULL,
  analysis_source VARCHAR(40) NOT NULL DEFAULT 'fallback',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_scam_user (user_id),
  CONSTRAINT fk_scam_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS phishing_analysis (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  url TEXT NOT NULL,
  domain VARCHAR(255) NULL,
  uses_https TINYINT(1) NOT NULL DEFAULT 0,
  risk_score INT NOT NULL DEFAULT 0,
  risk_level VARCHAR(16) NOT NULL,
  warnings_json TEXT NOT NULL,
  recommendations_json TEXT NOT NULL,
  virustotal_json TEXT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_phishing_user (user_id),
  CONSTRAINT fk_phishing_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS apk_analysis (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  filename VARCHAR(255) NOT NULL,
  file_size INT NOT NULL DEFAULT 0,
  sha256_hash CHAR(64) NOT NULL,
  md5_hash CHAR(32) NOT NULL,
  app_name VARCHAR(255) NULL,
  package_name VARCHAR(255) NULL,
  version_name VARCHAR(64) NULL,
  version_code VARCHAR(64) NULL,
  min_sdk VARCHAR(32) NULL,
  target_sdk VARCHAR(32) NULL,
  permissions_json TEXT NOT NULL,
  dangerous_permissions_json TEXT NOT NULL,
  suspicious_combos_json TEXT NOT NULL,
  recommendations_json TEXT NOT NULL,
  risk_score INT NOT NULL DEFAULT 0,
  risk_level VARCHAR(16) NOT NULL,
  analyzer_used VARCHAR(40) NOT NULL DEFAULT 'androguard',
  virustotal_json TEXT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_apk_user (user_id),
  INDEX idx_apk_sha256 (sha256_hash),
  CONSTRAINT fk_apk_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS quiz_results (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  category VARCHAR(64) NOT NULL DEFAULT 'all',
  score INT NOT NULL,
  total_questions INT NOT NULL,
  percentage INT NOT NULL,
  answers_json TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_quiz_user (user_id),
  CONSTRAINT fk_quiz_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS incident_reports (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  title VARCHAR(200) NOT NULL,
  incident_type VARCHAR(64) NOT NULL DEFAULT 'other',
  severity VARCHAR(16) NOT NULL DEFAULT 'Medium',
  description TEXT NOT NULL,
  suspicious_url TEXT NULL,
  suspicious_message TEXT NULL,
  evidence_original_name VARCHAR(255) NULL,
  evidence_stored_name VARCHAR(255) NULL,
  evidence_sha256 CHAR(64) NULL,
  evidence_mime VARCHAR(100) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_incident_user (user_id),
  CONSTRAINT fk_incident_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
