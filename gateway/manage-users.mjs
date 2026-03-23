#!/usr/bin/env node
/**
 * User management CLI for the auth gateway.
 *
 * Usage:
 *   node manage-users.mjs add <email> [name]     — add a user (prompts for password)
 *   node manage-users.mjs list                    — list all users
 *   node manage-users.mjs remove <email>          — remove a user and their sessions
 */

import Database from "better-sqlite3";
import * as argon2 from "argon2";
import readline from "node:readline";

const DB_PATH = process.env.GATEWAY_DB || "/gateway-data/gateway.db";
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

// Ensure tables exist
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id         TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    email      TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password   TEXT NOT NULL,
    name       TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_agent TEXT,
    ip         TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    last_used  TEXT DEFAULT (datetime('now'))
  );
`);

function prompt(question, hidden = false) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    if (hidden) {
      process.stdout.write(question);
      const stdin = process.stdin;
      const wasRaw = stdin.isRaw;
      if (stdin.setRawMode) stdin.setRawMode(true);
      let password = "";
      const onData = (ch) => {
        const c = ch.toString();
        if (c === "\n" || c === "\r") {
          if (stdin.setRawMode) stdin.setRawMode(wasRaw);
          stdin.removeListener("data", onData);
          process.stdout.write("\n");
          rl.close();
          resolve(password);
        } else if (c === "\u007F" || c === "\b") {
          password = password.slice(0, -1);
        } else if (c === "\u0003") {
          process.exit(1);
        } else {
          password += c;
        }
      };
      stdin.on("data", onData);
    } else {
      rl.question(question, (answer) => {
        rl.close();
        resolve(answer);
      });
    }
  });
}

const [action, ...args] = process.argv.slice(2);

switch (action) {
  case "add": {
    const email = args[0] || (await prompt("Email: "));
    const name = args[1] || (await prompt("Name (optional): ")) || email.split("@")[0];
    const password = await prompt("Password (min 8 chars): ", true);

    if (!email) { console.error("Email is required"); process.exit(1); }
    if (password.length < 8) { console.error("Password must be at least 8 characters"); process.exit(1); }

    const hash = await argon2.hash(password);
    try {
      db.prepare("INSERT INTO users (email, password, name) VALUES (?, ?, ?)").run(email, hash, name);
      console.log(`User '${email}' created successfully.`);
    } catch (e) {
      if (e.message?.includes("UNIQUE")) {
        console.error(`User '${email}' already exists.`);
        process.exit(1);
      }
      throw e;
    }
    break;
  }

  case "list": {
    const users = db.prepare("SELECT id, email, name, created_at FROM users ORDER BY created_at").all();
    if (users.length === 0) {
      console.log("No users found.");
    } else {
      console.log(`\n${"Email".padEnd(30)} ${"Name".padEnd(20)} ${"Created"}`);
      console.log("-".repeat(70));
      for (const u of users) {
        console.log(`${u.email.padEnd(30)} ${(u.name || "").padEnd(20)} ${u.created_at}`);
      }
      console.log(`\nTotal: ${users.length} user(s)`);
    }
    break;
  }

  case "remove": {
    const email = args[0];
    if (!email) { console.error("Usage: manage-users.mjs remove <email>"); process.exit(1); }
    const user = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
    if (!user) { console.error(`User '${email}' not found.`); process.exit(1); }
    db.prepare("DELETE FROM sessions WHERE user_id = ?").run(user.id);
    db.prepare("DELETE FROM users WHERE id = ?").run(user.id);
    console.log(`User '${email}' and their sessions removed.`);
    break;
  }

  default:
    console.log("Usage:");
    console.log("  node manage-users.mjs add [email] [name]  — add a user");
    console.log("  node manage-users.mjs list                — list users");
    console.log("  node manage-users.mjs remove <email>      — remove a user");
    process.exit(1);
}

db.close();
