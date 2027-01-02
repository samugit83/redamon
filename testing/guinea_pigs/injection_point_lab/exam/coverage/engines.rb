# What ERB and Slim do with the module's values. usage: engines.rb <values.json> <out.json>
require 'json'
require 'erb'
require 'slim'
V = JSON.parse(File.read(ARGV[0]))
ENGINES = {
  'ERB' => ->(s) { ERB.new(s).result },
  'Slim' => ->(s) { Slim::Template.new { "p #{s}" }.render }
}
def use(render, value)
  text = render.call('Hello ' + value).to_s
  [text.include?(value) ? 'same' : 'changed', text]
rescue Exception => e
  ['error', "#{e.class}: #{e.message}"[0, 2000]]
end
out = ENGINES.to_h do |name, render|
  [name, { works: use(render, 'acme')[0] != 'error', error: use(render, V['error']), plain: use(render, V['plain'])[0],
           changed: V['changed'].map { |v| use(render, v)[0] },
           arithmetic: V['arithmetic'].select { |v| use(render, v)[1].include?(V['product']) } }]
end
File.write(ARGV[1], JSON.generate(out))
