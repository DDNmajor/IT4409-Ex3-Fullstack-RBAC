const MAX_ATTEMPTS = Number(process.env.LOGIN_MAX_ATTEMPTS || 5);
const WINDOW_MS = Number(process.env.LOGIN_WINDOW_SEC || 900) * 1000;

const attempts = new Map();

const keyOf = (req, email) => `${req.ip}|${String(email).trim().toLowerCase()}`;

function retryAfterSec(key) {
  const a = attempts.get(key);
  if (!a) return 0;

  const left = a.firstAt + WINDOW_MS - Date.now();
  if (left <= 0) {
    attempts.delete(key); // hết cửa sổ -> xóa, đếm lại từ đầu
    return 0;
  }
  return a.count >= MAX_ATTEMPTS ? Math.ceil(left / 1000) : 0;
}

function recordFailure(key) {
  const a = attempts.get(key);
  if (!a || a.firstAt + WINDOW_MS <= Date.now()) {
    attempts.set(key, { count: 1, firstAt: Date.now() });
  } else {
    a.count += 1;
  }
}

const reset = (key) => attempts.delete(key);
setInterval(() => {
  for (const key of attempts.keys()) retryAfterSec(key);
}, 60 * 1000).unref();

module.exports = { keyOf, retryAfterSec, recordFailure, reset };