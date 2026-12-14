/* Публичный конфиг сайта (только данные для отображения, без секретов).
   Позволяет сайту подхватывать правки из панели управления сразу,
   без ручной выгрузки config.js. При статичном хостинге без бэкенда
   запрос получит 404 и сайт использует assets/js/config.js как раньше. */
'use strict';

const db = require('./_lib/db');
const { handle, json } = require('./_lib/http');

module.exports = handle(async (req, res, ctx) => {
  if (req.method !== 'GET') return json(res, 405, { error: 'Метод не поддерживается.' });
  const config = await db.getConfig();
  if (!config) return json(res, 404, { error: 'Конфигурация ещё не сохранялась.' });
  return json(res, 200, config);
});
