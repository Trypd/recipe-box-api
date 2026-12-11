# Security notes

2026-12-10

- Anonymous GET /recipes returned 200 and all 3 recipes with full fields, including a recipe marked `is_public: false`.
- Anonymous PATCH /recipes/1 returned 200. The title changed from "Shakshuka" to "HACKED TEST TITLE", confirmed by GET /recipes/1.
- Anonymous POST /recipes returned 201 and created test recipe id 4. Anonymous DELETE /recipes/4 returned 204. The follow-up GET /recipes/4 returned 404, confirming deletion.
