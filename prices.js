let rates=null,priceRevision='',reading=null,orderNumber='';
const formatter=new Intl.NumberFormat('tr-TR',{minimumFractionDigits:2,maximumFractionDigits:2});
const money=value=>value==null?'Fiyat sor':formatter.format(value/100)+' TL';
function quote(code,pieces=1){
 const type=code[0]==='M'&&Number(code[2])===65?'L':code[0],id=code[1];
 const rate=rates?.custom[type+':'+id]??rates?.[type];
 return rate==null?null:rate*(type==='B'?pieces:1);
}
function perItem(d){
 const count=d.code[0]==='B'?Array.from(d.name.trim().normalize('NFC').toLocaleUpperCase('tr-TR').normalize('NFC')).length+(Number(d.code[8])?2:0):1;
 return quote(d.code,count);
}
function rowText(row){
 const unit=perItem(row.design);
 return unit==null?'Fiyat sor':row.qty+' × '+money(unit)+' = '+money(row.qty*unit);
}
function hasFullPrice(){return !!rates&&cart.every(r=>perItem(r.design)!=null)}
function totalText(){
 if(!hasFullPrice())return 'Fiyat sor';
 return money(cart.reduce((sum,r)=>sum+perItem(r.design)*r.qty,0));
}
function showPrices(){
 for(const tab of document.querySelectorAll('main>section')){
   const panel=tab.shadowRoot;
   if(!panel?.quote)continue;
   const save=panel.getElementById('save'),label=panel.getElementById('quote');
   if(!label)continue;
   if(save.disabled){label.hidden=true;continue}
   label.hidden=false;
   const code=panel.quote(),amount=quote(code,code[2]);
   label.firstChild.textContent=code[0]==='B'&&amount!=null?code[2]+' parça × '+money(quote(code)):'Ürün fiyatı';
   label.lastChild.textContent=money(amount);
 }
}
function pricePanel(panel){
 const save=panel.getElementById('save'),el=document.createElement('div');
 el.id='quote';
 el.innerHTML='<span></span><strong></strong>';
 const style=document.createElement('style');
 style.textContent='#quote{display:flex;justify-content:space-between;gap:6px;align-items:center;padding:13px 0;margin-top:12px;border-top:1px solid #dedfd8;font-size:15px;color:#375b52}#quote[hidden]{display:none}#quote strong{font-size:20px;color:#174c41;white-space:nowrap}#save{margin-top:0!important}';
 panel.append(style);save.before(el);
 for(const event of ['click','input','change'])panel.addEventListener(event,()=>queueMicrotask(showPrices));

 new MutationObserver(()=>queueMicrotask(showPrices)).observe(save,{attributes:true,attributeFilter:['disabled']});
 showPrices();
}
function csvRows(text){
 const rows=[];let row=[],cell='',q=false;
 for(let i=0;i<text.length;i++){const c=text[i];
   if(q){if(c==='"'){if(text[i+1]==='"'){cell+='"';i++}else q=false}else cell+=c}
   else if(c==='"')q=true;else if(c===','){row.push(cell);cell=''}else if(c==='\n'){row.push(cell);rows.push(row);row=[];cell=''}else if(c!=='\r')cell+=c}
 row.push(cell);rows.push(row);return rows;
}
function sheetPrices(text){
 const rows=csvRows(text.replace(/^﻿/,'')),head=rows.shift().map(h=>h.trim().toLocaleLowerCase('tr-TR'));
 const ki=head.findIndex(h=>h.startsWith('kod')),fi=head.findIndex(h=>h.startsWith('fiyat'));
 if(ki<0||fi<0)return null;
 const prices={custom:{}};let whatsapp='';
 for(const r of rows){
   const code=(r[ki]||'').trim(),raw=(r[fi]||'').trim();
   if(!code||!raw)continue;
   if(code.toUpperCase()==='WHATSAPP'){whatsapp=raw.replace(/\D/g,'');continue}
   let t=raw.replace(/TL|₺|\s/gi,'');if(t.includes(','))t=t.replace(/\./g,'').replace(',','.');
   const v=Math.round(parseFloat(t)*100);if(!Number.isFinite(v)||v<0)continue;
   if(code.includes(':'))prices.custom[code]=v;else prices[code]=v;
 }
 let h=0;for(const c of text)h=(h*31+c.charCodeAt(0))|0;
 return {prices,whatsapp,revision:'tablo-'+(h>>>0).toString(36)};
}
function loadPrices(){
 if(reading)return reading;
 reading=(async()=>{
   try{
     let data=null;
     if(window.FIYAT_TABLOSU){
       try{
         const r=await fetch(window.FIYAT_TABLOSU,{cache:'no-store',signal:AbortSignal.timeout(7000)});
         if(r.ok)data=sheetPrices(await r.text());
       }catch(e){console.warn('Fiyat tablosu okunamadı',e)}
     }
     if(!data){
       const result=await fetch('./fiyatlar.json',{cache:'no-store',signal:AbortSignal.timeout(7000)});
       if(!result.ok)throw Error();
       data=await result.json();
     }
     if(data.revision===priceRevision&&rates)return;
     const changed=rates!==null&&JSON.stringify(rates)!==JSON.stringify(data.prices);
     orderNumber=data.whatsapp||'';
     rates=data.prices;priceRevision=data.revision;
     showPrices();
     if(basket.open){openCart();if(changed)byCartId('feedback').textContent='Fiyatlar güncellendi. Göndermeden önce toplamı kontrol et.'}
   }catch{
     rates=null;priceRevision='';orderNumber='';showPrices();
     if(basket.open)openCart();
   }finally{reading=null}
 })();
 return reading;
}
window.addEventListener('focus',loadPrices);
window.addEventListener('pageshow',loadPrices);
setInterval(()=>{if(!document.hidden)loadPrices()},20000);
