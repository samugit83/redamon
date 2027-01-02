'use strict';
const { toCsv } = require('acme-csv-tools');
const log = require('acme-logger');
const { table } = require('@acme/ui');

const month = process.argv[2];
const rows = [{ month, customer: 'Example Ltd', amount: '120.00' }];
log.info(table(rows));
process.stdout.write(toCsv(rows));
