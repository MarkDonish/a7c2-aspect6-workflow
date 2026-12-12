'use strict';

// Produce one offline page on stdout. Only the four named assets and index are read.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');

function read(name) {
  const file=path.join(__dirname,name);
  const stat=fs.lstatSync(file);
  if(!stat.isFile() || stat.size>200000) throw Error('Unexpected source file');
  return fs.readFileSync(file,'utf8').replace(/\r\n?/g,'\n');
}
function singlePage(){
  const hashes=[];
  let html=read('index.html').replace('<link rel="stylesheet" href="view.css">',
    ()=>'<style>\n'+read('view.css')+'</style>');
  const tags=[];
  for(const file of ['workflow.js','media.js','app.js']){
    const tag='<script defer src="'+file+'"></script>';
    if(!html.includes(tag)) throw Error('Missing script');
    html=html.replace(tag,'');
    const js=read(file);
    if(/<\/script/i.test(js)) throw Error('Unexpected script delimiter');
    hashes.push("'sha256-"+crypto.createHash('sha256').update(js).digest('base64')+"'");
    tags.push('<script>'+js+'</script>');
  }
  html=html.replace("script-src 'self'","script-src "+hashes.join(' '));
  html=html.replace('</body>',()=>tags.join('\n')+'\n</body>');
  if(/<script[^>]+src=|<link[^>]+stylesheet/.test(html)) throw Error('Unbundled dependency');
  return html;
}
if(require.main===module) process.stdout.write(singlePage());
module.exports=singlePage;
