# Secure-File-Encryption-System
Python file encryption app with AES-256-GCM, audit logs and a 3D interface
# 🔐 Secure File Encryption System

![Python](https://img.shields.io/badge/Python-3-blue) ![Encryption](https://img.shields.io/badge/AES--256-GCM-purple) ![License](https://img.shields.io/badge/License-MIT-green)

A local Python web app that protects files and secret messages with a password.
Course project for Introduction to Cyber Security and Information Assurance.

## Screenshots
![Login screen](screenshots/login.png)
![Dashboard](screenshots/dashboard.png)

## Features
- User accounts, with a 5-minute lockout after 3 wrong passwords
- AES-256-GCM encryption with a separate password for each file
- Secret messages, with or without a file
- Tampering attack demo and SHA-256 file check
- Hash-linked audit log, risk register and security summary

## Run
    pip install -r requirements.txt
    python secure_file_encryption_system.py

The browser opens at http://127.0.0.1:8765. An internet connection is needed for the 3D background.

## How it works
1. Sign in.
2. Choose a file or write a message, and set a password.
3. Send the .sfv file, and share the password separately.
4. The receiver signs in to the app and enters the password.

## Built with
Python, cryptography, HTML, CSS, JavaScript, Three.js

## Limitations
- For local use only; do not put it online without HTTPS and a security review.
- Forgotten passwords cannot be recovered.
- The lockout does not stop password guessing outside the app.

## Author
Wolf Hacker

⭐ If you find this project useful, please give it a star.
