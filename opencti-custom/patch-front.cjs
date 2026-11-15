// Version-specific, fail-closed overlay. Never silently patch another upstream build.
const fs = require('fs'), crypto = require('crypto'), path = require('path');
const root = process.argv[2] || '/opt/opencti/public';
const input = path.join(root, 'static/js/front-DLHELTLX.js');
let source = fs.readFileSync(input, 'utf8');
if (crypto.createHash('sha256').update(source).digest('hex') !== 'e42f965e27d444670744dcc1ef4b64c4ab20c476bd64eccfee38306349a535db') throw Error('Upstream bundle differs: rebase the documented source patch before updating');
const replacements = [
 ['(0,jve.jsx)(Jln,{data:mUn,style:o})', '(0,jve.jsx)(Jln,{data:mUn,style:o,onEachFeature:(feature,layer)=>window.osintGeo.bind(feature,layer,{startDate:e.osintStart,endDate:e.osintEnd,enabled:e.osintEnabled})})'],
 ['countries:R,cities:O,zoom:(F=m.zoom)!=null?F:2}', 'countries:R,cities:O,zoom:(F=m.zoom)!=null?F:2,osintStart:r,osintEnd:o,osintEnabled:s.osint_geo}'],
 ['return x?(0,kNe.jsx)(mo,{}):(0,kNe.jsx)(br,{})}})', 'return x&&s.osint_geo?(0,kNe.jsx)(xoe,{center:[25,20],zoom:2,countries:[],cities:[],osintStart:r,osintEnd:o,osintEnabled:!0}):x?(0,kNe.jsx)(mo,{}):(0,kNe.jsx)(br,{})}})']
];
for (const [before, after] of replacements) {
  if (source.split(before).length !== 2) throw Error('Unsupported upstream bundle: patch anchor count differs');
  source = source.replace(before, after);
}
const suffix = crypto.createHash('sha256').update(source).digest('hex').slice(0,12);
const filename = `front-osint-${suffix}.js`;
fs.writeFileSync(path.join(root,'static/js',filename),source);
let html = fs.readFileSync(path.join(root,'index.html'),'utf8');
if (!html.includes('/static/js/front-DLHELTLX.js')) throw Error('Unsupported upstream HTML');
const assetVersion = crypto.createHash('sha256').update(fs.readFileSync(path.join(root,'static/osint-geography.js'))).update(fs.readFileSync(path.join(root,'static/osint-geography.css'))).digest('hex').slice(0,12);
html=html.replace('/static/js/front-DLHELTLX.js', '/static/js/'+filename).replace('</head>', `<link rel="stylesheet" href="%BASE_PATH%/static/osint-geography.css?v=${assetVersion}"><script src="%BASE_PATH%/static/osint-geography.js?v=${assetVersion}"></script></head>`);
fs.writeFileSync(path.join(root,'index.html'),html);
console.log('OpenCTI 6.2.18 geography overlay installed:', filename);
