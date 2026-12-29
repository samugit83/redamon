// The same as databases.py for node-pg, mysql2, mssql and node:sqlite. usage: databases.cjs <values.json> <out.json>
const fs = require('fs'), need = n => require('/node/node_modules/' + n);
const VALUES = JSON.parse(fs.readFileSync(process.argv[2])).database;
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function wait(connect) { for (let i = 0; i < 90; i++) { try { return await connect(); } catch { await sleep(1000); } } return connect(); }
const places = (table, limit) => ({
  text: [`select name from ${table} where name='`, "'"], number: [`select name from ${table} where price=`, ''],
  like: [`select name from ${table} where name like '%`, "%'"], brackets: [`select name from ${table} where (name='`, "' and price>0)"],
  'order by': [`select name from ${table} order by `, ''], limit: limit || [`select name from ${table} limit `, ''],
});
(async () => {
  const pg = await wait(async () => { const c = new (need('pg').Client)({ host: 'pg', user: 'postgres', password: 'x' }); await c.connect(); return c; });
  await pg.query('create temp table p(name text, price int)');
  const my = await wait(() => need('mysql2/promise').createConnection({ host: 'my', user: 'root', password: 'x', database: 'd' }));
  await my.query('create temporary table p(name varchar(20), price int)');
  const ms = await wait(() => need('mssql').connect({ server: 'ms', user: 'sa', password: 'Str0ng-Pass', options: { trustServerCertificate: true } }));
  await ms.request().query('create table node_p(name varchar(20), price int)');
  const lite = new (require('node:sqlite').DatabaseSync)(':memory:'); lite.exec('create table p(name text, price int)');
  const rows = [];
  for (const [engine, driver, run, table] of [
    ['postgresql', 'node-pg', q => pg.query(q), places('p')], ['mysql', 'mysql2', q => my.query(q), places('p')],
    ['mssql', 'mssql', q => ms.request().query(q), places('node_p', ['select top (', ') name from node_p'])],
    ['sqlite', 'node:sqlite', q => lite.prepare(q).all(), places('p')]]) {
    for (const [place, [before, after]] of Object.entries(table))
      for (const [label, value] of Object.entries(VALUES[place])) {
        try { await run(before + value + after); }
        catch (e) { rows.push([engine, driver, place, label, e.message, String(e.stack).split('\n').slice(0, 3).join('\n')]); }
      }
  }
  fs.writeFileSync(process.argv[3], JSON.stringify(rows));
  console.log(rows.length, 'error texts from Node drivers');
  process.exit(0);
})();
