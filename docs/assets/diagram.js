// Draws an interactive diagram: steps that light up boxes and arrows, and boxes that show details when selected.
// The pages' own scripts hold the content:
//   zones: [x,y,width,height,title,class,title offset]   N: {id:[x,y,width,height,title,subtitle lines,description,code paths]}
//   E: {id:[path,label,x,y,anchor]}                      S: [title,text,status,box ids,arrow ids]
//   axis: [y,[x,label],...], a timeline with one part for each step, optional
//   more: {box id:'Page title in the menu#section'}, the page that explains that box
// A step lights up the ids it lists. An id with a minus in front, such as '-box', is crossed out: access is refused.
// Without steps it is a plain picture, with nothing to select.
function drawDiagram(id,{height,label,steps,status:prefix='',zones,N,E,S,axis,more={},start=0}){
const root=document.getElementById(id);
if(!root)return;
root.classList.add('arena-diagram');
root.style.setProperty('--sm-steps',S.length);
root.innerHTML=`
<div class="sm-steps" role="group" aria-label="${steps}"></div>
<div class="sm-now"><div aria-live="polite"><strong class="sm-title"></strong><p class="sm-text"></p><small class="sm-status"></small></div>
<div class="sm-nav"><button type="button" data-move="-1">Previous</button><button type="button" data-move="1">Next</button></div></div>
<div class="sm-scroll" tabindex="0" role="region" aria-label="Diagram, scrolls sideways on small screens"><svg viewBox="8 0 1184 ${height}" role="group" aria-label="${label}">
<defs><marker id="sm-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="11" markerHeight="11" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="context-stroke" stroke="none"/></marker></defs>
<g class="sm-zones"></g><g class="sm-edges"></g><g class="sm-nodes"></g><g class="sm-axis" aria-hidden="true"></g></svg></div>
<div class="sm-detail" aria-live="polite"><strong>Details</strong><p>Select any box above to see what it does and where to find it.</p></div>`;
if(!S.length)root.querySelectorAll('.sm-steps,.sm-now,.sm-detail').forEach(part=>part.remove());
const $=name=>root.querySelector('.sm-'+name);
const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;');
$('zones').innerHTML=zones.map(([x,y,w,h,t,c='z',i=16])=>`<rect class="${c}" x="${x}" y="${y}" width="${w}" height="${h}"/><text class="zt" x="${x+i}" y="${y+25}">${t}</text>`).join('');
$('edges').innerHTML=Object.entries(E).map(([k,[d,t,x,y,a]])=>`<g class="e" data-id="${k}"><path d="${d}" marker-end="url(#sm-arrow)"/>${t?`<text x="${x}" y="${y}" text-anchor="${a}">${t}</text>`:''}<text class="x" text-anchor="middle">✕</text></g>`).join('');
for(const g of $('edges').children){const path=g.querySelector('path'),at=path.getPointAtLength(path.getTotalLength()/2),x=g.querySelector('.x');x.setAttribute('x',at.x);x.setAttribute('y',at.y+7)}
$('nodes').innerHTML=Object.entries(N).map(([k,[x,y,w,h,t,l]])=>`<g class="n" data-id="${k}" tabindex="0" role="button" aria-label="${t}"><rect x="${x}" y="${y}" width="${w}" height="${h}"/><text class="t" x="${x+12}" y="${y+25}">${t}</text>${l.map((s,i)=>`<text x="${x+12}" y="${y+47+i*20}">${s}</text>`).join('')}<text class="x" x="${x+w-10}" y="${y+22}" text-anchor="end">✕</text></g>`).join('');
if(axis){
  const [y,...parts]=axis,end=1180;
  $('axis').innerHTML=parts.map(([x,t],i)=>{const to=parts[i+1]?.[0]??end;return `<g class="a"><path d="M${x} ${y}H${to}"${i===parts.length-1?' marker-end="url(#sm-arrow)"':''}/><path d="M${x} ${y-7}V${y+7}"/><text x="${(x+to)/2}" y="${y+24}" text-anchor="middle">${t}</text></g>`}).join('');
}
if(!S.length){
  root.classList.add('plain');root.querySelector('svg').setAttribute('role','img');
  for(const g of $('nodes').children)for(const name of ['tabindex','role'])g.removeAttribute(name);
  return;
}
$('steps').innerHTML=S.map((s,i)=>`<button type="button" data-i="${i}">${i+1}. ${s[0]}</button>`).join('');
let current=0;
const show=(i,move)=>{
  current=(i+S.length)%S.length;
  const [title,text,status,nodes,edges]=S[current],on=nodes.split(' '),lit=edges.split(' ');
  for(const b of $('steps').children)b.setAttribute('aria-pressed',+b.dataset.i===current);
  $('title').textContent=title;$('text').textContent=text;$('status').textContent=prefix+status;
  for(const [part,ids] of [['nodes',on],['edges',lit]])for(const g of $(part).children){
    g.classList.toggle('on',ids.includes(g.dataset.id));g.classList.toggle('no',ids.includes('-'+g.dataset.id));
  }
  [...$('axis').children].forEach((g,i)=>g.classList.toggle('on',i===current));
  const wrap=$('scroll'),scale=root.querySelector('svg').clientWidth/1184;
  if(move&&wrap.scrollWidth>wrap.clientWidth){const xs=on.map(k=>N[k.replace('-','')]).map(n=>n[0]+n[2]/2);wrap.scrollLeft=(Math.min(...xs)+Math.max(...xs))/2*scale-wrap.clientWidth/2}
};
// The menu is on every page, so it gives the right address however the site is built.
const readMore=k=>{
  const [title,section]=(more[k]||'').split('#');
  const page=title&&[...document.querySelectorAll('a.md-nav__link')].find(a=>a.textContent.trim()===title);
  return page?` <a href="${page.href.split('#')[0]}${section?'#'+section:''}">More in ${title}</a>`:'';
};
const pick=k=>{
  for(const g of $('nodes').children)g.classList.toggle('sel',g.dataset.id===k);
  const [,,,,title,,text,paths]=N[k];
  $('detail').innerHTML=`<strong>${title}</strong><p>${text}${readMore(k)}</p><div>${paths.map(p=>`<code>${esc(p)}</code>`).join('')}</div>`;
};
$('steps').addEventListener('click',e=>{const b=e.target.closest('button');if(b)show(+b.dataset.i,true)});
$('nav').addEventListener('click',e=>{const b=e.target.closest('button');if(b)show(current+ +b.dataset.move,true)});
const nodeOf=e=>e.target.closest('.n')?.dataset.id;
$('nodes').addEventListener('click',e=>{const k=nodeOf(e);if(k)pick(k)});
$('nodes').addEventListener('keydown',e=>{const k=nodeOf(e);if(k&&(e.key==='Enter'||e.key===' ')){e.preventDefault();pick(k)}});
show(start);
}
