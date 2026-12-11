// Generates memory_proofs.json with memory's own GuardrailProofEngine (its dist build, used read-only).
import { createRequire } from "node:module";
import { writeFileSync, readFileSync } from "node:fs";
import crypto from "node:crypto";
// usage: node generate_memory_fixture.mjs <out dir> <bulletproof-memory>/packages/mcp-server (built: npm run build)
const MEM = process.argv[3];
const require = createRequire(MEM + "/package.json");
const Database = require("better-sqlite3");
const { initGuardrailProofs } = await import(MEM + "/dist/guardrail-proofs.js");
const OUT = process.argv[2];
const K = OUT + "/memkeys";
const eng = await initGuardrailProofs({ dbPath: OUT + "/proofs.db", keysDir: K,
  privateKeyPath: K + "/ed25519-private.pem", publicKeyPath: K + "/ed25519-public.pem",
  generateKeysIfAbsent: true, policyVersion: "policy-v1", rekorUrl: null });
const S1 = "4f1c2a9e-1111-4aaa-8bbb-000000000001", OTHER = "9a9a9a9a-2222-4ccc-8ddd-000000000009";
const ops = [[S1, "memory_store", "ALLOW", "2026-12-11T10:00:03.000Z"], [OTHER, "memory_recall", "ALLOW", "2026-12-11T10:00:04.000Z"],
             [S1, "memory_forget", "DENY", "2026-12-11T10:00:07.000Z"]];
for (const [sid, tool, dec, ts] of ops) {
  const req = { tool_name: tool, args_hash: "ab".repeat(32), session_id: sid, timestamp: ts };
  const h1 = eng.preProof(req);
  eng.postProof({ h1, operation_id: tool + "-op", hook_log: { pre_hook_ran: true, post_hook_ran: true, policy_checks: [tool], duration_ms: 1 }, policy_decision: dec, req });
}
const db = new Database(OUT + "/proofs.db", { readonly: true });
const rows = db.prepare("SELECT * FROM guardrail_proofs ORDER BY rowid").all();
const pub = crypto.createPublicKey(readFileSync(K + "/ed25519-public.pem", "utf-8"));
const raw = pub.export({ format: "der", type: "spki" }).subarray(-32);
writeFileSync(OUT + "/memory_proofs.json", JSON.stringify({ public_key: raw.toString("base64url"), rows }, null, 1) + "\n");
console.log("rows", rows.length);
