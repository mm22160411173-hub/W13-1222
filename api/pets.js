const {
  getSql,
  ensureTables,
  getSessionUser,
  readJsonBody,
  sendJson,
} = require('./_db');

module.exports = async function handler(req, res) {
  try {
    const sql = getSql();
    await ensureTables(sql);

    const user = await getSessionUser(req, sql);
    if (!user) {
      return sendJson(res, 401, { error: '請先登入會員' });
    }

    if (req.method === 'GET') {
      const pets = await sql`
        SELECT id, name, species, size, notes, created_at
        FROM pets
        WHERE member_id = ${user.id}
        ORDER BY id DESC
      `;
      return sendJson(res, 200, { pets });
    }

    if (req.method === 'POST') {
      const body = await readJsonBody(req);
      const name = String(body.name || '').trim();
      const species = String(body.species || '').trim();
      const size = String(body.size || '').trim();
      const notes = String(body.notes || '').trim();

      if (!name) {
        return sendJson(res, 400, { error: '請填寫毛孩名字' });
      }
      if (!species) {
        return sendJson(res, 400, { error: '請選擇毛孩種類' });
      }
      if (!size) {
        return sendJson(res, 400, { error: '請選擇毛孩體型' });
      }

      const inserted = await sql`
        INSERT INTO pets (member_id, name, species, size, notes)
        VALUES (${user.id}, ${name}, ${species}, ${size}, ${notes})
        RETURNING id, name, species, size, notes, created_at
      `;
      return sendJson(res, 201, { pet: inserted[0] });
    }

    if (req.method === 'DELETE') {
      const url = new URL(req.url, 'http://localhost');
      const id = Number(url.searchParams.get('id'));
      if (!Number.isInteger(id) || id <= 0) {
        return sendJson(res, 400, { error: '無效的毛孩編號' });
      }

      const deleted = await sql`
        DELETE FROM pets
        WHERE id = ${id} AND member_id = ${user.id}
        RETURNING id
      `;
      if (!deleted.length) {
        return sendJson(res, 404, { error: '找不到這筆毛孩資料，或沒有刪除權限' });
      }
      return sendJson(res, 200, { ok: true, id: deleted[0].id });
    }

    return sendJson(res, 405, { error: '不支援的請求方式' });
  } catch (err) {
    console.error('pets error:', err);
    return sendJson(res, 500, { error: '伺服器發生錯誤，請稍後再試' });
  }
};
