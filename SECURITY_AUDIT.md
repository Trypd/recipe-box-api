# Recipe API security audit

Date: 2026-12-12

| Area | Request / Evidence | Expected | Observed | Conclusion |
|---|---|---|---|---|
| Anonymous write | `POST /recipes` with no token and `{"title":"Test no auth","ingredients":"none"}` | 401 | 401 `{"error":"invalid or missing token"}`; no recipe created | Authentication required for writes |
| Password storage | `SELECT id, username, password_hash FROM users LIMIT 3` | Hashes only | Three `scrypt:32768:8:1$...$...` values, no plaintext | Passwords stored as salted hashes |
| Cross-user delete | `DELETE /recipes/5` as Alice, a verified normal non-owner | 403 | 403 `{"error":"forbidden: not the owner or admin"}` | Ownership and role checks enforced |
| Original exploit regression | Anonymous `PATCH /recipes/1` with `{"title":"HACKED AGAIN"}`, then GET | Blocked, no mutation | 401; follow-up title remains `HACKED TEST TITLE` | Original anonymous edit exploit is dead |
| Collection visibility | `GET /recipes` without a token | Public recipes only | No private recipes in the array | Private records do not leak through the collection |
| Private owner read | `GET /recipes/6` with Dave's token | 200 | 200 with `is_public: false` | Owner can read a private recipe directly |

The edit and delete matrix was also verified: anonymous requests return 401, ordinary non-owners return 403, and owners or admins succeed with 200/204.
