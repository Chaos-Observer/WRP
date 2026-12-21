const panel=document.querySelector('#pilotReport')
let report
document.querySelector('#previewReport').onclick=async()=>{
  const reply=await fetch('/metrics',{cache:'no-store'})
  report=await reply.json()
  document.querySelector('#reportText').textContent=JSON.stringify(report,null,2)
  document.querySelector('#copy').textContent='复制报告'
  panel.showModal()
}
document.querySelector('#saveReport').onclick=()=>{
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}))
  a.download='wrp-pilot-'+report.run+'.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
  panel.close()
}
document.querySelector('#closeReport').onclick=()=>panel.close()

const collect=document.querySelector('#collect')
document.querySelector('#aggregate').onclick=()=>collect.showModal()
document.querySelector('#closeCollect').onclick=()=>collect.close()
const operations={login:'登录',logout:'退出',register:'注册',grant:'代理授权',move:'转移',queue:'登记',cancel:'撤回',settle:'结算',state:'状态',export:'导出',other:'其他'}
const limits=[10,50,100,250,500,1000,2000,5000,10000]
function parseReport(text){
  const d=JSON.parse(text)
  if(!d||d.schema!=='wrp-pilot/1'||d.mode!=='local'||d.build!=='0.1.0-alpha.1'||
     typeof d.run!=='string'||!/^[a-f0-9]{24}$/.test(d.run)||
     JSON.stringify(d.bins_ms)!==JSON.stringify(limits)||!Number.isSafeInteger(d.uptime_s)||
     d.uptime_s<0||d.uptime_s>31536000||!d.counts||typeof d.counts!=='object'||Array.isArray(d.counts))throw Error()
  let total=0
  for(const [k,r] of Object.entries(d.counts)){
    if(!Object.hasOwn(operations,k)||!Array.isArray(r)||r.length!==13||
      !r.every(n=>Number.isSafeInteger(n)&&n>=0&&n<=1e8))throw Error()
    const n=r[0]+r[1]+r[2]
    if(n!==r.slice(3).reduce((a,b)=>a+b,0))throw Error()
    total+=n
  }
  return {...d,total}
}
document.querySelector('#copy').onclick=async()=>{
  try{
    await navigator.clipboard.writeText(JSON.stringify(report))
    document.querySelector('#copy').textContent='已复制'
  }catch{
    document.querySelector('#reportText').textContent=JSON.stringify(report)
    const range=document.createRange()
    range.selectNodeContents(document.querySelector('#reportText'))
    getSelection().removeAllRanges()
    getSelection().addRange(range)
    document.querySelector('#copy').textContent='请按 Ctrl+C'
  }
}
document.querySelector('#files').onchange=e=>aggregate(e.target.files)
document.querySelector('#parseText').onclick=()=>{
 const raw=document.querySelector('#pasteData').value.trim()
 aggregate(raw.split(/\r?\n/).filter(x=>x.trim()).map(x=>new Blob([x])))
}
async function aggregate(files){
  const runs=new Map()
  let bad=0,duplicates=0
  const output=document.querySelector('#overview')
  output.textContent='正在汇总…'
  for(const f of files){
    try{
      if(f.size>16384)throw Error()
      const d=parseReport(await f.text())
      const old=runs.get(d.run)
      if(old){
        duplicates++
        if(old.uptime_s>d.uptime_s||(old.uptime_s===d.uptime_s&&old.total>=d.total))continue
      }
      runs.set(d.run,d)
    }catch{bad++}
  }
  const all=new Map()
  for(const d of runs.values())for(const [op,row] of Object.entries(d.counts)){
    const prior=all.get(op)||Array(13).fill(0)
    all.set(op,row.map((n,i)=>n+prior[i]))
  }
  output.textContent='有效运行 '+runs.size+'　重复 '+duplicates+'　无法读取 '+bad
  const table=document.createElement('table')
  function add(cells){
    const tr=table.insertRow()
    for(const value of cells)tr.insertCell().textContent=value
  }
  add(['操作','成功','拒绝','错误','P50 ms','P95 ms'])
  for(const [k,r] of all){
    function upper(p){
      let n=0
      for(let i=0;i<limits.length;i++){
        n+=r[3+i]
        if(n*100>=p*(r[0]+r[1]+r[2]))return limits[i]
      }
      return '>10000'
    }
    add([operations[k],...r.slice(0,3),upper(50),upper(95)])
  }
  output.append(table)
}
