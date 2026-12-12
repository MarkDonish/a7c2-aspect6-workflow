'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const fs = require('node:fs');
const path = require('node:path');
const A = require('./workflow.js');
const M = require('./media.js');

const profile = { model:'a7c2', fw:'201', health:'ok', history:'stock', menu:'native',
  license:'yes', backup:'settings' };
const look = { type:'look', active:'present', order:'before', scope:'shared', review:'unknown' };
const base = (changes={}, mods=[], pair='none') => A.evaluate({...profile,...changes}, mods, pair);

test('No result offers firmware installation, even with a license and equal copies', () => {
  for (const model of ['a7c2','other','unknown'])
    for (const fw of ['201','200','later','older','unknown'])
      for (const health of ['ok','issue','unknown'])
        for (const menu of ['native','marker','six','partial','unknown'])
          for (const history of ['stock','tuned','third','unknown']) {
            const r = base({model,fw,health,menu,history},[],'same');
            assert.equal(r.installable,false);
            if (health!=='ok' || model!=='a7c2' || ['older','unknown'].includes(fw)
                || ['partial','unknown'].includes(menu) || ['third','unknown'].includes(history))
              assert.equal(r.canPlan,false);
            if (fw!=='201' || menu!=='six' || health!=='ok' || model!=='a7c2')
              assert.equal(r.customCheck,false);
          }
  assert.equal(base().canPlan,true);
  assert.equal(base({fw:'200'}).canPlan,true);
  assert.equal(base({license:'no'}).canPlan,false);
  assert.equal(base({history:'tuned'}).canPlan,true);
  assert.equal(base({menu:'marker'}).customCheck,false);
  assert.equal(base({menu:'six'}).customCheck,true);
  assert.equal(base({model:'bad'}).canPlan,false);
  assert.equal(base({backup:'foreign'}).canPlan,false);
  assert.equal(base({},[],'different').canPlan,false);
  assert.equal(base({},[],'error').canPlan,false);
});
test('History is not erased by matching files or later additions', () => {
  const r=base({history:'third',menu:'six'},[look,{...look,type:'video',order:'after'}],'same');
  assert.equal(r.canPlan,false);
  assert.equal(r.customCheck,true);
  assert.match(r.notes.join(' '),/外观/);
  assert.match(r.notes.join(' '),/之后|后来/);
  assert.equal(base({history:'third'},[{...look,scope:'separate',review:'checked'}]).canPlan,true);
  for(const delta of [{active:'unknown'},{order:'unknown'},{scope:'unknown'},{review:'unknown'}]){
    assert.equal(base({history:'third'},[{...look,scope:'separate',review:'checked',...delta}]).canPlan,false);
  }
});
test('All 16 slot masks preserve occupied or unknown slots and use native markers', () => {
  for(let mask=0;mask<16;mask++){
    const s=[0,1,2,3].map(i=>mask&(1<<i)?'empty':i%2?'held':'unknown');
    const p=A.allocate(s);
    assert.equal(p.length,s.filter(x=>x==='empty').length);
    assert.equal(new Set(p.map(x=>x.index)).size,p.length);
    for(const x of p) {
      assert.equal(s[x.index],'empty');
      assert.ok(['17:6','65:24','7:6','21:9'].includes(x.ratio));
    }
  }
  assert.deepEqual(A.allocate(['empty','empty']),[]);
  assert.deepEqual(A.allocate(['empty','held','unknown','held'],['21:9']),[{index:0,ratio:'21:9'}]);
  assert.deepEqual(A.allocate(Array(4).fill('empty'),['17:6','17:6']),[]);
});
test('All 30 JPEG dimensions match the worksheet and have no duplicate key', () => {
  const paper=fs.readFileSync(path.join(__dirname,'FIELD-CHECK.md'),'utf8');
  const dims=new Set();
  for (const [ratio,pairs] of Object.entries(A.sizes)){
    for(const [i,[w,h]] of pairs.entries()){
      const grade='LMS'[i];
      assert.ok(paper.includes('| '+ratio+' | '+grade+' | '+w+'×'+h+' |'));
      dims.add(w+'×'+h);
      const key=A.identify(w,h);
      assert.equal(key,ratio+' '+grade);
      assert.equal(A.identify(h,w),key);
    }
  }
  assert.equal(dims.size,30);
  assert.equal(A.identify(17,6),null);
});
test('Center crops keep exact sizes and separate adjacent ratios',()=>{
  for (const grade of 'LMS'){
    for (const ratio of A.ratios) {
      const [w,h]=A.sizes['3:2']['LMS'.indexOf(grade)];
      const a=A.frame(ratio,grade);
      const b=A.frame(ratio,grade,true);
      assert.deepEqual([a.width+2*a.x,a.height+2*a.y],[w,h]);
      assert.deepEqual([b.width,b.height,b.x,b.y],[a.height,a.width,a.y,a.x]);
    }
    assert.equal(A.frame('21:9',grade).height-A.frame('2.35:1',grade).height,16);
    assert.equal(A.judge('2.35:1 '+grade,'21:9 '+grade,'original',false,base({menu:'six'})),'wrong');
  }
  assert.throws(()=>A.frame('3:2','L'));
  assert.throws(()=>A.frame('17:6','XL'));
});
test('Marker, third-party export and the tool’s own crop do not count as originals',()=>{
  const key='2.35:1 L';
  for(const origin of ['unknown','marker','edited','playback']){
    assert.equal(A.judge(key,key,origin,false,base({menu:'six'})),'excluded');
  }
  assert.equal(A.judge(key,key,'original',true,base({menu:'six'})),'copy');
  assert.equal(A.judge(key,key,'original',false,base({menu:'marker'})),'context');
  assert.equal(A.judge(key,key,'original',false,base({menu:'six'})),'match');
  assert.equal(A.judge('3:2 L','3:2 L','original',false,base()),'match');
  assert.equal(A.judge('3:2 L','3:2 L','original',false,base({health:'issue'})),'context');
});

test('Grid PNG, sizes, per-chunk checksums, transparency and symmetry',async()=>{
  for(const grade of 'LMS') for(const ratio of A.ratios){
    const png=Buffer.from(await M.grid(A.frame(ratio,grade)));
    assert.ok(png.length<=256000);
    assert.equal(png.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
    let pos=8, raw;
    const types=[];
    while(pos<png.length){
      const len=png.readUInt32BE(pos),end=pos+len+8;
      const type=png.toString('ascii',pos+4,pos+8);
      types.push(type);
      assert.equal(zlib.crc32(png.subarray(pos+4,end)),png.readUInt32BE(end));
      if (type==='IHDR') assert.deepEqual([png.readUInt32BE(pos+8),png.readUInt32BE(pos+12),png[pos+16],png[pos+17]],[630,420,8,6]);
      if (type==='IDAT') raw=zlib.inflateSync(png.subarray(pos+8,end));
      pos=end+4;
    }
    assert.deepEqual(types,['IHDR','IDAT','IEND']);
    assert.equal(raw.length,420*2521);
    const alpha=(x,y)=>raw[y*2521+1+x*4+3];
    const rect=A.frame(ratio,grade);
    const offset=Math.round(rect.x?630*rect.x/(2*rect.x+rect.width):420*rect.y/(2*rect.y+rect.height));
    const len=rect.x?630:420;
    const line=i=>rect.x?alpha(i,210):alpha(315,i);
    for(let i=0;i<len;i++){
      const v=Math.min(i,len-i-1);
      assert.equal(line(i)>0,v>=offset-5 && v<offset);
    }
    assert.equal(alpha(315,210),0);
    assert.match(A.pngName(ratio,grade),/^[A-Za-z0-9_-]{1,59}\.PNG$/);
  }
});
test('No empty, oversized, unrelated or reused backup may pass', async()=>{
  const a=new File(['abc'],'one.zip'), b=new File(['abc'],'two.zip'),c=new File(['abd'],'three.zip');
  assert.equal(await M.compare(a,b),'same');
  assert.equal(await M.compare(a,c),'different');
  assert.equal(await M.compare(a,a),'error');
  assert.equal(await M.compare(a,new File([],'empty.zip')),'error');
  assert.equal(await M.compare(a,new File(['abc'],'anything.exe')),'error');
  assert.equal(await M.compare(a,{size:129*1024*1024,name:'other.zip'}),'error');
});
test('Malformed inputs rejected and ZIP entry names fixed',async()=>{
  for(const bad of [[],[255,216,255,217],Array(64).fill(0)]){
    await assert.rejects(()=>M.inspect(new Blob([new Uint8Array(bad)])));
  }
  for(const name of ['../bad.PNG','/PRIVATE','abc\\d','test.jpg','A6_x.PNG']){
    assert.throws(()=>M.archive([{name,data:new Uint8Array([1])}]));
  }
});

test('JPEG scan component count must agree with the segment length',async()=>{
  const truncated=new Uint8Array([255,216, 255,192,0,11,8,18,64,27,96,1,1,17,0,
    255,218,0,8,3,1,0,0,63,0, 1,1,1,1,1,1, 255,217]);
  await assert.rejects(()=>M.inspect(new Blob([truncated])));
});

test('ZIP order, filenames and checksum cover only selected grid lines',async()=>{
  const selected=['7:6','2.35:1'];
  const zip=Buffer.from(await (await M.gridPack(A,selected,'M')).arrayBuffer());
  const end=zip.length-22;
  assert.equal(zip.readUInt32LE(end),0x06054b50);
  assert.equal(zip.readUInt16LE(end+10),selected.length);
  let i=zip.readUInt32LE(end+16),local=0;
  for(const ratio of selected){
    assert.equal(zip.readUInt32LE(i),0x02014b50);
    assert.equal(zip.readUInt32LE(i+42),local);
    assert.equal(zip.readUInt32LE(local),0x04034b50);
    const n=zip.readUInt16LE(i+28),size=zip.readUInt32LE(i+20),start=local+30+n;
    const name='PRIVATE/SONY/PRO/GRIDLINE/'+A.pngName(ratio,'M');
    assert.equal(zip.toString('ascii',local+30,start),name);
    assert.equal(zip.toString('ascii',i+46,i+46+n),name);
    const part=zip.subarray(start,start+size);
    assert.equal(zlib.crc32(part),zip.readUInt32LE(i+16));
    assert.equal(zlib.crc32(part),zip.readUInt32LE(local+14));
    assert.deepEqual(part,Buffer.from(await M.grid(A.frame(ratio,'M'))));
    local=start+size;i+=46+n;
  }
  assert.equal(local,zip.readUInt32LE(end+16));
  assert.equal(i,end);
});
test('Single file is self-contained and every script is hash-bound',()=>{
  const html=require('./build.cjs')();
  const hashes=[...html.matchAll(/'sha256-([A-Za-z0-9+/=]+)'/g)].map(m=>m[1]);
  const scripts=[...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m=>m[1]);
  assert.equal(scripts.length,3);
  assert.deepEqual(scripts.map(js=>require('node:crypto').createHash('sha256').update(js).digest('base64')),hashes);
  assert.ok(html.includes("connect-src 'none'"));
  assert.doesNotMatch(html,/<script[^>]+src=|<link[^>]+stylesheet|fetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket|navigator\.|document\.cookie|localStorage|sessionStorage|indexedDB|\.innerHTML\s*=|https?:\/\//i);
});

test('File preparation is independent of camera installation for every backup history',()=>{
  for(const backup of ['unknown','none','settings','early','current','foreign']){
    for(const pair of ['none','reading','same','different','error']){
      const result=base({backup,health:'issue'},[],pair);
      assert.equal(result.installable,false);
      assert.equal(result.canPlan,false);
      assert.equal(result.nativeCheck,false);
      assert.equal(result.customCheck,false);
      assert.equal(base({backup},[],pair).installable,false);
    }
  }
  const page=require('./build.cjs')();
  const form=page.match(/<div id="fileChecklist">([\s\S]*?)<\/div>/)?.[1] || '';
  assert.equal((form.match(/type="checkbox"/g)||[]).length,4);
  assert.doesNotMatch(form,/\schecked\b|type="text"/);
  assert.match(page,/aspect6_backup\.py/);
  assert.match(page,/文件取回不代表机身可恢复/);
});
