"use strict";
const { Pool } = require("pg");
let pool;
function getPool() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_NOT_CONFIGURED");
  if (!pool) pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    max: 5,
    idleTimeoutMillis: 10000,
    connectionTimeoutMillis: 5000,
    ssl: process.env.DATABASE_SSL === "disable" ? false : { rejectUnauthorized: true }
  });
  return pool;
}
async function query(text, values) { return getPool().query(text, values); }
module.exports = { getPool, query };
