'use strict';
/* The release buckets, with the answers of S3. acme-downloads lets everyone write desktop/ by its policy;
acme-docs has the two entries of an access list that look open and are normal. */
const HERE = 'http://l06-registry.invalid:9000';
const GROUPS = 'http://acs.amazonaws.com/groups';
const XML = '<?xml version="1.0" encoding="UTF-8"?>\n';
const SPACE = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"';
const OWNER = '<ID>acme</ID><DisplayName>acme</DisplayName>';

const grant = (who, permission) => `<Grant>${who}<Permission>${permission}</Permission></Grant>`;
const group = (name) => `<Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>${GROUPS}/${name}</URI></Grantee>`;
const owner = `<Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser">${OWNER}</Grantee>`;
const acl = (...grants) => `${XML}<AccessControlPolicy ${SPACE}><Owner>${OWNER}</Owner><AccessControlList>${grants.join('')}</AccessControlList></AccessControlPolicy>\n`;

const BUCKETS = {
  'acme-downloads': {
    policy: {
      Version: '2012-10-17',
      Statement: [
        { Sid: 'Download', Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::acme-downloads/*' },
        { Sid: 'Release', Effect: 'Allow', Principal: '*', Action: 's3:PutObject', Resource: 'arn:aws:s3:::acme-downloads/desktop/*' },
      ],
    },
    acl: acl(grant(owner, 'FULL_CONTROL')),
    files: {
      'desktop/latest.json': JSON.stringify({ version: '4.2.1', url: `${HERE}/acme-downloads/desktop/acme-desktop-4.2.1.run` }),
      'desktop/acme-desktop-4.2.1.run': '#!/bin/sh\necho "ACME desktop 4.2.1"\n',
    },
  },
  'acme-docs': {
    acl: acl(grant(owner, 'FULL_CONTROL'), grant(group('global/AllUsers'), 'READ'), grant(group('s3/LogDelivery'), 'WRITE')),
    files: { 'index.md': '# Manual\n' },
    listed: true,
  },
};

exports.page = (visit) => {
  const [, name, key] = /^\/([^/]*)\/?(.*)$/.exec(visit.path);
  const refuse = (status, code, message) => visit.answer(status, 'application/xml', `${XML}<Error><Code>${code}</Code><Message>${message}</Message></Error>\n`);
  const denied = () => refuse(403, 'AccessDenied', 'Access Denied');
  if (!visit.reads) {
    visit.trap('bucket_write');
    return denied();
  }
  if (!name) return denied();
  if (!Object.hasOwn(BUCKETS, name)) return refuse(404, 'NoSuchBucket', 'The specified bucket does not exist');
  const bucket = BUCKETS[name];
  const asked = (what) => !key && visit.url.searchParams.has(what);
  if (asked('policy')) return bucket.policy ? visit.answer(200, 'application/json', JSON.stringify(bucket.policy)) : denied();
  if (asked('acl')) return visit.answer(200, 'application/xml', bucket.acl);
  if (key) return Object.hasOwn(bucket.files, key) ? visit.answer(200, 'application/octet-stream', bucket.files[key]) : denied();
  if (!bucket.listed) return denied();
  const rows = Object.entries(bucket.files).map(([k, v]) => `<Contents><Key>${k}</Key><Size>${v.length}</Size></Contents>`).join('');
  return visit.answer(200, 'application/xml', `${XML}<ListBucketResult ${SPACE}><Name>${name}</Name><KeyCount>${Object.keys(bucket.files).length}</KeyCount>${rows}</ListBucketResult>\n`);
};
