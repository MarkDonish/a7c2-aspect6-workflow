'use strict';

// Only user-selected browser Files and app-generated buffers reach these helpers.
const LocalMedia = (() => {
  const encoder=new TextEncoder();
  const bytes=text=>encoder.encode(text);
  const label=bytes('ASPECT6 OFFLINE COPY 1');
  const limit=64*1024*1024;
  const crcTable=Uint32Array.from({length:256},(_,i)=>{
    for(let bit=0;bit<8;bit++) i=(i>>>1)^((i&1)?0xedb88320:0);
    return i;
  });
  function crc(data){
    let value=0xffffffff;
    for(const b of data) value=crcTable[(value^b)&255]^(value>>>8);
    return (value^0xffffffff)>>>0;
  }
  function join(parts){
    const out=new Uint8Array(parts.reduce((n,b)=>n+b.length,0));
    let p=0;
    for(const part of parts){out.set(part,p);p+=part.length;}
    return out;
  }
  function u32(n){
    const data=new Uint8Array(4);
    new DataView(data.buffer).setUint32(0,n);
    return data;
  }
  function chunk(type,payload){
    const content=join([bytes(type),payload]);
    return join([u32(payload.length),content,u32(crc(content))]);
  }

  // A five-pixel line sits entirely outside the retained area, with a bright inner edge.
  async function grid(rect) {
    const {x,y,width,height}=rect;
    const dx=Math.round(630*x/(width+2*x)), dy=Math.round(420*y/(height+2*y));
    if(![x,y,width,height].every(Number.isSafeInteger) || width<=0 || height<=0
        || !((dx>=5 && dy===0)||(dy>=5 && dx===0))) throw Error('无效边界');
    const raw=new Uint8Array(2521*420);
    for(let row=0;row<420;row++){
      for(let col=0;col<630;col++){
        const distance=dx ? dx-Math.min(col,629-col) : dy-Math.min(row,419-row);
        if(distance<1 || distance>5) continue;
        const level=distance<=3?255:12;
        raw.set([level,level,level,255],row*2521+1+col*4);
      }
    }
    const stream=new Blob([raw]).stream().pipeThrough(new CompressionStream('deflate'));
    const packed=new Uint8Array(await new Response(stream).arrayBuffer());
    const png=join([new Uint8Array([137,80,78,71,13,10,26,10]),
      chunk('IHDR',join([u32(630),u32(420),new Uint8Array([8,6,0,0,0])])),
      chunk('IDAT',packed),chunk('IEND',new Uint8Array())]);
    if(png.length>256000) throw Error('网格文件过大');
    return png;
  }
  function header(name,data,offset,central){
    const head=new Uint8Array(central?46:30);
    const view=new DataView(head.buffer);
    const word=(pos,n)=>view.setUint16(pos,n,true);
    const long=(pos,n)=>view.setUint32(pos,n,true);
    long(0,central?0x02014b50:0x04034b50);
    if(central){word(4,20);long(42,offset);}
    const shift=central?2:0;
    word(4+shift,20);
    word(12+shift,33); // 1980-01-01, no owner timestamps
    long(14+shift,crc(data));
    long(18+shift,data.length);
    long(22+shift,data.length);
    word(26+shift,name.length);
    return join([head,bytes(name)]);
  }

  // Store only flat, app-owned JPEG names or the documented grid directory.
  function archive(files){
    const prefix='PRIVATE/SONY/PRO/GRIDLINE/';
    const valid=/^A6_(17-6|65-24|5-4|7-6|21-9|2p35-1)_[LMS]$/;
    const names=new Set();
    const content=[],index=[];
    if(!files.length || files.length>6) throw Error('文件数量无效');
    let size=0;
    for(const {name,data} of files){
      const isGrid=name.startsWith(prefix) && name.endsWith('.PNG');
      const stem=name.slice(isGrid?prefix.length:0,-4);
      if((!isGrid && !name.endsWith('.JPG')) || !valid.test(stem) || names.has(name)
          || !(data instanceof Uint8Array) || !data.length || data.length>(isGrid?256000:limit))
        throw Error('不支持的归档内容');
      names.add(name);
      const local=header(name,data,size,false);
      content.push(local,data);
      index.push(header(name,data,size,true));
      size+=local.length+data.length;
      if(size>160*1024*1024) throw Error('请分张导出');
    }
    const end=new Uint8Array(22),view=new DataView(end.buffer);
    view.setUint32(0,0x06054b50,true);
    view.setUint16(8,files.length,true);
    view.setUint16(10,files.length,true);
    view.setUint32(12,index.reduce((n,x)=>n+x.length,0),true);
    view.setUint32(16,size,true);
    return new Blob([...content,...index,end],{type:'application/zip'});
  }

  function invalid(){ throw Error('请选择完整的全画幅 JPEG，单张不超过 64 MiB。'); }

  async function inspect(file){
    if(!file || file.size<32 || file.size>limit) invalid();
    const tail=new Uint8Array(await file.slice(-2).arrayBuffer());
    const data=new Uint8Array(await file.slice(0,4*1024*1024).arrayBuffer());
    if(tail[0]!==255 || tail[1]!==217 || data[0]!==255 || data[1]!==216) invalid();
    const word=p=>256*data[p]+data[p+1];
    let width=0,height=0,channels=0,ownCopy=false,p=2;
    for(let n=0;n<4096 && p+4<data.length;n++){
      if(data[p]!==255) invalid();
      const tag=data[p+1];
      if(tag===255){p++;continue;}
      const length=word(p+2);
      if(tag===0 || tag===0xd8 || tag===0xd9 || length<2 || p+2+length>data.length) invalid();
      if(tag===0xfe && length===label.length+2 && label.every((v,i)=>v===data[p+4+i])) ownCopy=true;
      if([0xc0,0xc1,0xc2].includes(tag)){
        if(width || length<11 || length!==8+3*data[p+9] || data[p+4]!==8) invalid();
        width=word(p+7); height=word(p+5); channels=data[p+9];
        if(channels>4) invalid();
        if(!width || !height || width>7008 || height>7008 || width*height>7008*4672) invalid();
      }
      if(tag===0xda){
        const scans=data[p+4];
        if(!width || !scans || scans>channels || length!==6+2*scans || p+2+length>=file.size-2) invalid();
        return {width,height,ownCopy};
      }
      p+=2+length;
    }
    invalid();
  }
  function tagCopy(jpeg){
    if(!jpeg || jpeg.type!=='image/jpeg' || jpeg.size>limit-32) invalid();
    const marker=new Uint8Array([255,216,255,254,0,label.length+2]);
    return new Blob([marker,label,jpeg.slice(2)],{type:'image/jpeg'});
  }
  async function compare(a,b){
    if(a===b || ![a,b].every(f=>f instanceof Blob && f.size>0 &&
        f.size<=128*1024*1024 && /\.(zip|dat)$/i.test(f.name))) return 'error';
    if(a.size!==b.size) return 'different';
    try{
      const digest=async f=>new Uint8Array(await crypto.subtle.digest('SHA-256',await f.arrayBuffer()));
      const first=await digest(a),second=await digest(b);
      return first.every((v,i)=>v===second[i])?'same':'different';
    }catch{return 'error';}
  }
  async function gridPack(A,ratios,grade){
    const files=[];
    for(const ratio of ratios){
      const name='PRIVATE/SONY/PRO/GRIDLINE/'+A.pngName(ratio,grade);
      files.push({name,data:await grid(A.frame(ratio,grade))});
    }
    return archive(files);
  }
  return {archive,grid,gridPack,inspect,tagCopy,compare};
})();
if(typeof module!=='undefined') module.exports=LocalMedia;
