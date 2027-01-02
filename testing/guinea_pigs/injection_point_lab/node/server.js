// Injection point lab, the `node` application: Express with a real MongoDB, EJS and Pug.
// Every buggy page (B..) has a safe twin (S..). The bugs are real: lab networks only.
'use strict'
const fs = require('fs')
const express = require('express')
const ejs = require('ejs')
const pug = require('pug')
const { MongoClient } = require('mongodb')

const HITS = '/tmp/hits.jsonl'
const PRODUCTS = [
  { sku: 'SH-100', brand: 'acme', title: 'Trail running shoes', price: 80 },
  { sku: 'SH-200', brand: 'zenith', title: 'Leather city shoes', price: 120 },
  { sku: 'JK-100', brand: 'acme', title: 'Rain jacket', price: 95 },
  { sku: 'JK-200', brand: 'polar', title: 'Winter jacket', price: 190 },
  { sku: 'SK-100', brand: 'polar', title: 'Merino socks', price: 12 },
]
const app = express()          // Express 4: `term[$ne]=x` arrives as an object
let products

const text = (value) => String(value).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)
const page = (title, body) => `<!doctype html><html><head><title>${title}</title></head><body><h1>${title}</h1>${body}`
  + '<p><a href="/">Home</a></p></body></html>'
const table = (rows) => (rows.length
  ? `<table>${rows.map((r) => `<tr><td>${text(r.title)}</td><td>${text(r.brand)}</td><td>${r.price}</td></tr>`).join('')}</table>`
  : '<p>No results.</p>')
const find = (filter) => products.find(filter, { projection: { _id: 0 } }).sort({ sku: 1 }).toArray()

// The lab's truth about what was sent: one JSON line per request, no HTTP surface for it.
app.use((req, res, next) => {
  const at = Date.now() / 1000
  const chunks = []
  req.on('data', (c) => chunks.push(c))
  req.on('end', () => {
    req.raw = Buffer.concat(chunks).toString('latin1')
    if ((req.headers['content-type'] || '').includes('json')) {
      try { req.body = JSON.parse(req.raw || '{}') } catch { req.body = null }
    }
    const [path, query = ''] = req.originalUrl.split(/\?(.*)/s)
    const names = [...new URLSearchParams(query).keys(), ...Object.keys(req.body || {})]
    res.on('finish', () => fs.appendFileSync(HITS, JSON.stringify({
      t: at, method: req.method, path: decodeURIComponent(path), query, fields: names, body: req.raw.slice(0, 8192),
      status: res.statusCode, from: req.socket.remoteAddress,
      headers: Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k.replace(/(^|-)\w/g, (c) => c.toUpperCase()), v])),
    }) + '\n'))
    next()
  })
})

// Express 4 leaves a rejected handler hanging: hand its error on.
const wait = (handler) => (req, res, next) => handler(req, res).catch(next)

const ROUTES = ['filter', 'query', 'lookup']
const LINKS = ['/node/search?term=acme', '/node/browse?term=acme', '/node/hello?name=Anna', '/node/welcome?name=Anna',
  '/node/banner?label=sale', '/node/ribbon?label=sale']
app.get('/', (_req, res) => res.send(page('Node store', `<ul>${LINKS.map((u) => `<li><a href="${u}">${u.split('?')[0]}</a></li>`).join('')}</ul>`
  + '<a href="/openapi.json">API</a><script src="/static/app.js"></script>')))
app.get('/static/app.js', (_req, res) => res.type('application/javascript').send(
  ROUTES.map((n) => `const ${n} = (brand) => fetch('/api/products/${n}', {method: 'POST', `
    + "headers: {'Content-Type': 'application/json'}, body: JSON.stringify({brand})})").join('\n')))
// Each names itself: Katana drops a page whose content it has seen, so with one shared 404 it would report one of the three.
for (const n of ROUTES) app.get(`/api/products/${n}`, (_req, res) => res.status(405).set('Allow', 'POST').json({ error: `/api/products/${n} answers POST only` }))
const operation = { requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { brand: { type: 'string', example: 'acme' } } } } } } }
app.get('/openapi.json', (_req, res) => res.json({ openapi: '3.0.3', info: { title: 'Node API', version: '1' },
  paths: Object.fromEntries(ROUTES.map((n) => [`/api/products/${n}`, { post: operation }])) }))

app.get('/node/search', wait(async (req, res) => res.send(page('Search', table(await find({ brand: req.query.term }))))))       // B09
app.get('/node/browse', wait(async (req, res) => {                                                                        // S09
  if (typeof req.query.term !== 'string') return res.status(400).send(page('Browse', '<p>The brand is not valid.</p>'))
  return res.send(page('Browse', table(await find({ brand: req.query.term }))))
}))
app.get('/node/hello', (req, res) => res.send(page('Hello', ejs.render(`<p>Hello ${req.query.name || ''}</p>`))))         // EJS bug
app.get('/node/welcome', (req, res) => res.send(page('Welcome', ejs.render('<p>Hello <%= name %></p>', { name: req.query.name || '' }))))
app.get('/node/banner', (req, res) => res.send(page('Banner', pug.render(`p Now: ${req.query.label || ''}`))))            // Pug bug
app.get('/node/ribbon', (req, res) => res.send(page('Ribbon', pug.render('p Now: #{label}', { label: req.query.label || '' }))))

const brandOf = (req) => (req.body && typeof req.body === 'object' ? req.body.brand : undefined)
app.post('/api/products/filter', wait(async (req, res) => res.json(await find({ brand: brandOf(req) }))))                       // B08
app.post('/api/products/query', wait(async (req, res) => res.json(await find({ brand: String(brandOf(req)) }))))                // S08a
app.post('/api/products/lookup', wait(async (req, res) => {                                                                    // S08b
  const brand = brandOf(req)
  res.json(await find(brand && typeof brand === 'object' ? {} : { brand }))
}))

app.use((_req, res) => res.status(404).send(page('Not found', '<p>There is no such page.</p>')))
app.use((_err, _req, res, _next) => res.status(500).send(page('Something went wrong', '<p>Please try again later.</p>')))

async function main() {
  const client = new MongoClient(`mongodb://${process.env.MONGO_HOST}:27017`, { serverSelectionTimeoutMS: 60000 })
  await client.connect()
  products = client.db('lab').collection('products')
  await products.deleteMany({})
  await products.insertMany(PRODUCTS.map((p) => ({ ...p })))
  app.listen(80, () => console.log('node lab ready'))
}
main()
