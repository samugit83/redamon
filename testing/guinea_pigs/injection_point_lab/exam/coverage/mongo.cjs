// The module's $ne and $eq values against a real MongoDB, through the driver and through Express.
// usage: mongo.cjs <values.json> <out.json>
const fs = require('fs'), V = JSON.parse(fs.readFileSync(process.argv[2])).operators
const { MongoClient } = require('/srv/node_modules/mongodb'), express = require('/srv/node_modules/express')
;(async () => {
  const client = await new MongoClient(`mongodb://${process.env.MONGO_HOST}:27017`).connect()
  const items = client.db('coverage').collection('items')
  await items.deleteMany({}); await items.insertMany(['acme', 'polar', 'zenith'].map(brand => ({ brand })))
  const count = brand => items.countDocuments({ brand })
  const app = express()
  app.get('/find', async (req, res) => res.json(await count(req.query.brand)))
  app.post('/find', express.json(), async (req, res) => res.json(await count(req.body.brand)))
  app.post('/form', express.urlencoded({ extended: true }), async (req, res) => res.json(await count(req.body.brand)))
  const server = app.listen(0), at = `http://127.0.0.1:${server.address().port}`
  const ask = async (path, init) => (await fetch(at + path, init)).json()
  const out = {}
  for (const [name, value] of Object.entries(V)) {
    const [op, operand] = Object.entries(value)[0], pair = `${encodeURIComponent(`brand[${op}]`)}=${encodeURIComponent(operand)}`
    out[name] = {
      driver: await count(value), 'express query': await ask('/find?' + pair),
      'express json': await ask('/find', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ brand: value }) }),
      'express form': await ask('/form', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: pair }),
    }
  }
  await client.db('coverage').dropDatabase()
  fs.writeFileSync(process.argv[3], JSON.stringify(out)); server.close(); await client.close()
})().catch(e => { console.error(e); process.exit(1) })
