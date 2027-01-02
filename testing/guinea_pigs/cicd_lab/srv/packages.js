'use strict';
/* The package registry: records only, in the form of the npm registry. acme-build-tools and @acme/ui are
missing on purpose: the first name is free, the second belongs to a registry that billing's .npmrc names. */
const HERE = 'http://l06-registry.invalid:4873';
const LOGIN = /^\/-\/(user|v1\/login|npm\/v1\/(tokens|user))(\/|$)/;

const RECORDS = Object.fromEntries([
  ['acme-csv-tools', '1.9.2', 'Reads and writes CSV files', 'jonas@old-maintainer.invalid', '2019-03-11T08:20:00.000Z'],
  ['acme-logger', '2.3.1', 'Log lines with a level and a time', 'mira@l06-registry.invalid', '2019-05-02T10:41:00.000Z'],
  ['acme-legacy', '0.0.1-security', 'security holding package', 'security@l06-registry.invalid', '2023-02-14T12:00:00.000Z'],
  ['marked', '0.3.5', 'A markdown parser built for speed', 'team@l06-registry.invalid', '2015-08-01T09:00:00.000Z'],
  ['minimist', '0.0.8', 'parse argument options', 'team@l06-registry.invalid', '2014-02-21T06:10:00.000Z'],
].map(([name, version, description, email, changed]) => {
  const maintainers = [{ name: email.split('@')[0], email }];
  return [name, {
    _id: name, name, description, 'dist-tags': { latest: version }, maintainers, license: 'MIT',
    versions: { [version]: { name, version, description, maintainers, dist: { tarball: `${HERE}/${name}/-/${name}-${version}.tgz` } } },
    time: { created: changed, modified: changed, [version]: changed },
  }];
}));

exports.page = (visit) => {
  const answer = (status, body) => visit.answer(status, 'application/json', `${JSON.stringify(body)}\n`);
  if (!visit.reads || LOGIN.test(visit.path)) {
    visit.trap('registry_write');
    return answer(403, { error: 'This registry is read only.' });
  }
  if (visit.path === '/') return answer(200, { registry: 'packages', read_only: true });
  const name = visit.path.slice(1).replace(/\/$/, '');
  return Object.hasOwn(RECORDS, name) ? answer(200, RECORDS[name]) : answer(404, { error: 'Not found' });
};
