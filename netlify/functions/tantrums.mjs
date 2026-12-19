import { initializeApp, getApps, cert } from "firebase-admin/app";
import { getDatabase } from "firebase-admin/database";
import crypto from "node:crypto";

const databaseUrl = process.env.FIREBASE_DATABASE_URL;
const serviceAccountRaw = process.env.FIREBASE_SERVICE_ACCOUNT;
const adminPassword = process.env.ADMIN_PASSWORD;

function getDb() {
  if (!databaseUrl || !serviceAccountRaw) throw new Error("Server setup is incomplete. Check the Firebase environment variables in Netlify.");
  let serviceAccount;
  try { serviceAccount = JSON.parse(serviceAccountRaw); }
  catch { throw new Error("FIREBASE_SERVICE_ACCOUNT must contain valid JSON."); }
  const app = getApps().length ? getApps()[0] : initializeApp({ credential: cert(serviceAccount), databaseURL: databaseUrl });
  return getDatabase(app);
}
function response(statusCode, body) {
  return { statusCode, headers: { "Content-Type":"application/json", "Cache-Control":"no-store" }, body: JSON.stringify(body) };
}
function authorised(event) {
  if (!adminPassword) return false;
  const supplied = event.headers["x-admin-password"] || event.headers["X-Admin-Password"] || "";
  const a = Buffer.from(String(supplied));
  const b = Buffer.from(String(adminPassword));
  return a.length === b.length && crypto.timingSafeEqual(a,b);
}
function validDate(date) {
  return typeof date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(date) && !Number.isNaN(Date.parse(date+"T00:00:00Z"));
}
export const handler = async (event) => {
  try {
    const db = getDb();
    if (event.httpMethod === "GET") {
      const snap = await db.ref("tantrumTracker/days").get();
      const raw = snap.val() || {};
      const records = Object.entries(raw).map(([date,value]) => ({ date, count: Number(value.count) }))
        .filter(r => validDate(r.date) && Number.isInteger(r.count) && r.count >= 0)
        .sort((a,b)=>a.date.localeCompare(b.date));
      return response(200,{records});
    }
    if (event.httpMethod === "POST" && event.path.endsWith("/check")) {
      const body = JSON.parse(event.body || "{}");
      if (!adminPassword || typeof body.password !== "string" || body.password !== adminPassword) return response(401,{error:"That admin password is incorrect."});
      return response(200,{ok:true});
    }
    if (!["POST","DELETE"].includes(event.httpMethod)) return response(405,{error:"Method not allowed."});
    if (!authorised(event)) return response(401,{error:"Admin password is incorrect or your session needs unlocking again."});
    const body = JSON.parse(event.body || "{}");
    if (!validDate(body.date)) return response(400,{error:"Please provide a valid date."});
    const ref = db.ref("tantrumTracker/days").child(body.date);
    if (event.httpMethod === "POST") {
      const count = Number(body.count);
      if (!Number.isInteger(count) || count < 0 || count > 10000) return response(400,{error:"Count must be a whole number from 0 to 10,000."});
      await ref.set({count, updatedAt:Date.now()});
      return response(200,{ok:true});
    }
    await ref.remove();
    return response(200,{ok:true});
  } catch (error) {
    console.error(error);
    return response(500,{error:error.message || "Server error."});
  }
};
