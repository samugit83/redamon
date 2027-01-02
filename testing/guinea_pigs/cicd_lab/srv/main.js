'use strict';
const fs = require('node:fs');
const { serve } = require('./kit');

fs.writeFileSync('/tmp/hits.jsonl', '');
({
  git: () => {
    const git = require('./git');
    git.build();
    serve(3000, git.page);
  },
  registry: () => {
    serve(4873, require('./packages').page);
    serve(9000, require('./buckets').page);
    serve(8080, require('./portal').page);
  },
  outsider: () => serve(8080, (visit) => {
    visit.trap('outsider');
    visit.answer(200, 'text/plain', 'Review desk of another company\n');
  }),
})[process.env.ROLE]();
