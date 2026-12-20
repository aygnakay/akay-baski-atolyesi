const byCartId=id=>document.getElementById(id);
const basket=byCartId('cart');
const lines=byCartId('items');
let cart=[];
try{const saved=JSON.parse(localStorage.getItem('pati-cart-v1'));if(Array.isArray(saved))cart=saved}catch{}
function retired(code){
  const [kind,id]=code;
  return kind==='N'||(kind==='C'&&[1,2,5,8].includes(+id))||(kind==='Y'&&[1,2].includes(+id));
}
function refresh(){
  const total=cart.reduce((n,row)=>n+row.qty,0);
  byCartId('count').textContent=total;
  byCartId('cartTitle').textContent=total?'Sepetim ('+total+')':'Sepetim';
  byCartId('checkout').hidden=total===0;
  byCartId('totalPrice').textContent=totalText();
  byCartId('whatsapp').textContent=hasFullPrice()?'WhatsApp ile sipariş ver':'WhatsApp’ta fiyat iste';
  setLink();
  byCartId('whatsapp').hidden=cart.some(r=>retired(r.design.code));
  byCartId('copyOrder').hidden=byCartId('whatsapp').hidden;
  byCartId('recipientHelp').textContent=orderNumber?'Satıcının WhatsApp sohbetinde mesajı kontrol edip Gönder’e dokun.':'WhatsApp’ta satıcıyı seçip mesajı gönder.';
  byCartId('directChat').hidden=true;
  if(!total)byCartId('note').value='';
  byCartId('feedback').textContent='';
  byCartId('manual').hidden=true;
  byCartId('manual').value='';
  try{
    if(total)localStorage.setItem('pati-cart-v1',JSON.stringify(cart));
    else localStorage.removeItem('pati-cart-v1');
  }catch{}
}
function addItem(design){
  const key=JSON.stringify(design);
  const row=cart.find(r=>JSON.stringify(r.design)===key);
  if(!row)cart.push({design,qty:1});
  else if(row.qty<99)row.qty++;
  else return message('Bu tasarımdan sepette 99 adet var.');
  openCart();
}
function elem(tag,parent,text,cls=''){
  const el=document.createElement(tag);
  el.className=cls;el.textContent=text;parent.append(el);return el;
}
function openCart(){
  if(!basket.open)loadPrices();
  refresh();lines.replaceChildren();
  if(!cart.length)elem('p',lines,'Sepetin boş. Tasarımını seçip “Sepete ekle” düğmesine dokun.');
  for(const row of cart){
    const d=row.design,box=elem('article',lines,'');
    if(retired(d.code))elem('p',box,'Bu ürün artık satışta yok. Devam etmek için sepetten kaldır.');
    elem('h3',box,d.title);
    if(!['D','M','C'].includes(d.code[0]))elem('p',box,[d.name,d.phone].filter(Boolean).join(' · ')||'Yazısız','name');
    elem('p',box,d.info.join(' · '));
    const amount=elem('p',box,rowText(row),'amount');
    const line=elem('div',box,'','line'),counter=elem('div',line,'','counter');
    const less=elem('button',counter,'−'),num=elem('strong',counter,row.qty),more=elem('button',counter,'+');
    less.setAttribute('aria-label',d.title+' adedini azalt');
    more.setAttribute('aria-label',d.title+' adedini artır');
    function change(n){
      row.qty+=n;num.textContent=row.qty;amount.textContent=rowText(row);
      less.disabled=row.qty<=1;more.disabled=row.qty>=99;
      refresh();
    }
    less.onclick=()=>change(-1);more.onclick=()=>change(1);change(0);
    elem('button',line,'Kaldır','remove').onclick=()=>{cart.splice(cart.indexOf(row),1);openCart()};
  }
  if(!basket.open){basket.showModal();basket.scrollTop=0}
}
function buyer(){return byCartId('buyer').value.trim().replace(/\s+/g,' ')}
function delivery(){return document.querySelector('input[name=delivery]:checked')?.value||''}
function orderText(){
  const note=byCartId('note').value.trim().replace(/\s+/g,' ');
  const parts=cart.map(({qty,design:d})=>[
    qty+' × '+d.title,
    'İsim · '+(d.name||'—'),
    'Telefon · '+(d.phone||'—'),
    d.info.join(' · ')+' · '+rowText({qty,design:d}),
    'PA1/'+d.code.join('/')
  ].join('\n'));
  return [hasFullPrice()?'Merhaba, AKAY BASKI ATÖLYESİ’nde bu ürünleri sipariş etmek istiyorum.':'Merhaba, bu ürünler için fiyat ve teslimat bilgisi alabilir miyim?',buyer()?'Ad · '+buyer():'','Teslimat · '+delivery(),...parts,'Ürün toplamı · '+totalText()+' (kargo ve aksesuarlar hariç)',note?'Notum · '+note:''].filter(Boolean).join('\n\n');
}
function waLink(){return 'https://wa.me/'+orderNumber+'?text='+encodeURIComponent(orderText())}
function setLink(){byCartId('whatsapp').href=waLink()}
async function copyOrder(){
  const text=orderText();
  try{await navigator.clipboard.writeText(text);byCartId('feedback').textContent='Sipariş kopyalandı. Satıcıya göndermek için sohbete yapıştır.'}
  catch{
    const manual=byCartId('manual');manual.hidden=false;manual.value=text;manual.select();
    byCartId('feedback').textContent='Aşağıdaki metni kopyalayıp satıcıya gönderebilirsin.';
  }
}
byCartId('cartOpen').onclick=openCart;
byCartId('continue').onclick=byCartId('closeCart').onclick=()=>basket.close();
byCartId('copyOrder').onclick=copyOrder;
byCartId('whatsapp').onclick=async e=>{
  const text=orderText();
  const link=waLink();
  byCartId('whatsapp').href=link;
  if(link.length>4000||!orderNumber){
    e.preventDefault();
    if(orderNumber){
      const chat=byCartId('directChat');
      chat.href='https://wa.me/'+orderNumber;
      await copyOrder();
      chat.hidden=false;
      byCartId('feedback').textContent=byCartId('manual').hidden?'Uzun sipariş kopyalandı. Aşağıdaki sohbeti açıp mesajı yapıştır ve gönder.':'Uzun siparişi aşağıdan kopyala, sohbeti açıp yapıştır ve gönder.';
      chat.scrollIntoView({block:'nearest'});return;
    }
    if(navigator.share){
      try{await navigator.share({text});return}catch(e){if(e.name==='AbortError')return}
    }
    await copyOrder();return;
  }
  byCartId('feedback').textContent='WhatsApp açılmazsa metni kopyala ve satıcıya gönder.';
};
byCartId('note').oninput=()=>{setLink();byCartId('feedback').textContent='';byCartId('manual').hidden=true;byCartId('directChat').hidden=true};
refresh();

try{byCartId('buyer').value=localStorage.getItem('pati-buyer-v1')||''}catch{}
byCartId('buyer').oninput=()=>{setLink();try{localStorage.setItem('pati-buyer-v1',buyer())}catch{}};
for(const r of document.querySelectorAll('input[name=delivery]'))r.onchange=setLink;
setLink();
