// What each JavaScript template engine does with the module's values. usage: engines.cjs <values.json> <out.json>
const fs = require('fs'), V = JSON.parse(fs.readFileSync(process.argv[2])), need = n => require('/node/node_modules/' + n);
const ENGINES = {
  EJS: s => need('ejs').render(s, {}), Nunjucks: s => need('nunjucks').renderString(s, {}),
  Handlebars: s => need('handlebars').compile(s)({}), Mustache: s => need('mustache').render(s, {}),
  Pug: s => need('pug').render('p ' + s), doT: s => need('dot').template(s)({}),
  Eta: s => new (need('eta').Eta)().renderString(s, {}), Underscore: s => need('underscore').template(s)({}),
  Lodash: s => need('lodash').template(s)({}), Hogan: s => need('hogan.js').compile(s).render({}),
  LiquidJS: s => new (need('liquidjs').Liquid)().parseAndRenderSync(s, {}), ArtTemplate: s => need('art-template').render(s, {}),
  TwigJS: s => need('twig').twig({ data: s, rethrow: true }).render({}), VelocityJS: s => need('velocityjs').render(s, {}),
};
function use(render, value) {
  try { const text = String(render('Hello ' + value)); return [text.includes(value) ? 'same' : 'changed', text]; }
  catch (e) { return ['error', String(e && e.stack || e).slice(0, 2000)]; }
}
const out = {};
for (const [name, render] of Object.entries(ENGINES))
  out[name] = { works: use(render, 'acme')[0] !== 'error', error: use(render, V.error), plain: use(render, V.plain)[0], changed: V.changed.map(v => use(render, v)[0]),
    arithmetic: V.arithmetic.filter(v => use(render, v)[1].includes(V.product)) };
fs.writeFileSync(process.argv[3], JSON.stringify(out));
