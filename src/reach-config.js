'use strict';
module.exports = {
  prefix: 'zovoOtelview',
  triesKey: 'zovoOtelview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditObsConfig', title: 'Audit OTel & Prometheus configs', command: 'zovoOtelview.auditObsConfig' },
    { id: 'diffObsConfigs', title: 'Compare two observability configs', command: 'zovoOtelview.diffObsConfigs' },
    { id: 'exportObsInventory', title: 'Export pipeline & alert inventory', command: 'zovoOtelview.exportObsInventory' },
  ],
};
