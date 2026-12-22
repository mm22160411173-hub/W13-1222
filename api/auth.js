const {
  getSql,
  ensureTables,
  hashPassword,
  verifyPassword,
  createSession,
  getSessionUser,
  setSessionCookie,
  clearSessionCookie,
  readJsonBody,
  sendJson,
} = require('./_db');

module.exports = async function handler(req, res) {
  try {
    const sql = getSql();
    await ensureTables(sql);

    if (req.method === 'GET') {
      const user = await getSessionUser(req, sql);
      if (!user) {
        return sendJson(res, 200, { user: null });
      }
      return sendJson(res, 200, { user: { id: user.id, email: user.email } });
    }

    if (req.method !== 'POST') {
      return sendJson(res, 405, { error: '不支援的請求方式' });
    }

    const body = await readJsonBody(req);
    const action = (body.action || '').trim();

    if (action === 'logout') {
      const user = await getSessionUser(req, sql);
      if (user) {
        await sql`DELETE FROM sessions WHERE token = ${user.token}`;
      }
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }

    const email = (body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    if (!email || !email.includes('@')) {
      return sendJson(res, 400, { error: '請輸入正確的 Email' });
    }
    if (password.length < 6) {
      return sendJson(res, 400, { error: '密碼至少需要 6 個字' });
    }

    if (action === 'register') {
      const existing = await sql`SELECT id FROM members WHERE email = ${email} LIMIT 1`;
      if (existing.length) {
        return sendJson(res, 409, { error: '這個 Email 已經註冊過了，請直接登入' });
      }
      const passwordHash = hashPassword(password);
      const inserted = await sql`
        INSERT INTO members (email, password_hash)
        VALUES (${email}, ${passwordHash})
        RETURNING id, email
      `;
      const member = inserted[0];
      const token = await createSession(sql, member.id);
      setSessionCookie(res, token);
      return sendJson(res, 201, { user: { id: member.id, email: member.email } });
    }

    if (action === 'login') {
      const rows = await sql`
        SELECT id, email, password_hash
        FROM members
        WHERE email = ${email}
        LIMIT 1
      `;
      if (!rows.length || !verifyPassword(password, rows[0].password_hash)) {
        return sendJson(res, 401, { error: 'Email 或密碼不正確' });
      }
      const member = rows[0];
      const token = await createSession(sql, member.id);
      setSessionCookie(res, token);
      return sendJson(res, 200, { user: { id: member.id, email: member.email } });
    }

    return sendJson(res, 400, { error: '未知的操作' });
  } catch (err) {
    console.error('auth error:', err);
    return sendJson(res, 500, { error: '伺服器發生錯誤，請稍後再試' });
  }
};
