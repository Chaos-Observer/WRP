"""Render the verified O1 fixture. No external URLs, dependencies or live node access."""
import json
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/'artifacts/o1'
source = ROOT/'specs/v0.6/ordered-1.json'
v = json.loads(source.read_text(encoding='utf8'))
metrics = v['measurements']
assert len(metrics)==11
for m,segment in zip(metrics,v['segments']):
    raw = bytes.fromhex(segment['snapshot'])
    magic,scope,total,balance,floor,last,delivered,spent,prefix = unpack_from('>4s32sQQQQQQ32s',raw)
    assert magic==b'WRO1' and len(raw)==116+49*(last-floor)==m['bytes']
    assert [balance,floor,last,delivered,spent]==[m[k] for k in ('balance','floor','last','delivered','spent')]
    m['prefix']=prefix.hex()
    m['openSpend']=total-balance-spent
    m['root']=sha256(raw).hexdigest()
before,after,final = metrics[-3:]
pct=100*(1-after['bytes']/before['bytes'])
assert total==2000 and before['balance']==after['balance']==992 and final['balance']==991
assert round(pct,2)==98.21 and v['lost_replies']==[0,1]
template = r"""<!doctype html>
<html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WRP · O1 资源流验证</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f5f2;color:#182f33;font:16px/1.65 "Segoe UI","Microsoft YaHei",sans-serif;font-variant-numeric:tabular-nums}main{max-width:1080px;padding:24px;margin:auto}header,.spread{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
header{margin-bottom:20px;font-size:14px}.brand{font-weight:750;letter-spacing:1px}.brand b{background:#17383b;color:#f8fffc;padding:7px 10px;border-radius:6px;margin-right:10px}
article{border:1px solid #dfe7e2;background:white;border-radius:20px;margin:18px 0;padding:clamp(18px,4vw,36px)}.hero{background:#113639;color:white;border:0}
small,.muted{color:#587270;font-size:14px}.hero small{color:#c1dfd6}h1,h2,p{margin:0 0 12px}h1{font-size:clamp(24px,4vw,38px)}h2{font-size:22px}
strong{font-size:clamp(40px,7vw,68px);color:#aff0bd;letter-spacing:-1px;line-height:1.2}.hero .spread{margin:8px 0 20px}
.hero p{color:#d5e9e3}button{font:inherit;cursor:pointer;border:1px solid #d7e3de;border-radius:7px;padding:6px 12px;color:#18463e;background:white}button:hover,button[aria-pressed=true]{background:#e2f5eb;border-color:#22846d}
:focus-visible{outline:3px solid #e8ab3e;outline-offset:3px}.chart{display:grid;grid-template-columns:repeat(11,1fr);gap:clamp(2px,1vw,12px);margin-top:22px}
.chart button{font:14px/1.5 "Segoe UI",sans-serif;padding:4px 0;display:grid;grid-template-rows:145px 24px;align-items:end;background:#f4f7f6;border:1px solid transparent;color:#4f6769}
.chart button[aria-pressed=true]{border-color:#177f67;color:#075b48;font-weight:bold;background:#e8f5ed}.chart i{background:#93adbe;margin:0 12%;border-radius:4px 4px 0 0;display:block}.chart button[aria-pressed=true] i{background:#067d67}.chart button:nth-child(9) i{background:#e5a450}.scale{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:15px 0 0}.scale span{margin-left:auto}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:22px 0}.grid div{border-top:1px solid #d6e5de;padding-top:12px}.grid b{display:block;font:600 clamp(21px,3vw,30px)/1.5 "Segoe UI",sans-serif}
#equation{background:#f2f7f3;border-radius:10px;padding:14px;font-weight:600}.scroll{overflow:auto}
table{width:100%;border-collapse:collapse;white-space:nowrap}td,th{padding:10px;text-align:left;border-bottom:1px solid #dce6e0}th{font-size:14px;color:#526768}td:last-child,th:last-child{text-align:right}td:nth-child(3){font-family:Consolas,monospace;font-size:14px}tr:last-child td{color:#007559;font-weight:600}
code{overflow-wrap:anywhere;white-space:normal}summary{cursor:pointer;color:#166453}details{margin-top:12px}footer{font-size:14px;color:#607775;margin:12px 0 30px}
@media(max-width:600px){main{padding:12px}.grid{grid-template-columns:repeat(2,1fr)}.scale span{width:100%}.chart button{grid-template-rows:94px 24px}.spread{align-items:flex-start}}
</style>
<main><header><span class="brand"><b>WRP</b> O1 / 有序资源流</span><span class="muted">v0.6 实验　·　单机三副本　·　离线记录</span></header>
<article class="hero"><small>签名动作 77 次　 /　封存 11 次　 /　丢失回执 2 份</small>
<h1>清理 1,008 条明细后，余额仍为 992</h1>
<div class="spread"><div><strong>98.21%</strong><br><small>快照正文减少</small></div>
<div><b style="font-size:25px">50,292 → 900 字节</b><br><small>分块从 7 个降至 1 个，仍保留 16 条明细</small></div></div>
<p>第 9 次封存时，交付方已确认前 1,008 条决定。清理时两个见证均已投票，写者没有收到回执。第二任期接管后重试同一清理，随后从新快照恢复。</p>
<small>统计仅覆盖规范编码的当前快照。封存头、审计向量、数据库文件和备份另计。</small></article>
<article><div class="spread"><h2>逐次查看封存状态</h2><small>柱高表示快照字节数</small></div>
<div class="chart" id="chart" aria-label="选择封存序号"></div>
<div class="scale"><button onclick="show(8)">清理前</button><button onclick="show(9)">接管后</button><button onclick="show(10)">继续写入</button><span id="label" class="muted"></span></div>
<section aria-live="polite"><div class="grid" id="grid"></div><p id="equation"></p><p id="note" class="muted"></p></section>
<details><summary>核对当前快照与已关闭范围</summary><div id="hashes"></div></details></article>
<article><h2>重启后的七次请求</h2><p class="muted">原先已经清理的操作需另查历史。只有最后一条新请求改变余额。</p>
<div class="scroll"><table><thead><tr><th>操作序号</th><th>输入</th><th>结果</th><th>余额</th></tr></thead><tbody id="results"></tbody></table></div></article>
<footer>数据来自 ordered-1.json。Python 运行三份受保护的本地副本，Node.js 保留全量明细并独立复算。此页只展示固定测试向量，不连接运行中的世界。<br>向量 SHA-256　<code>__SHA__</code></footer></main>
<script>
const data=__DATA__, replies=__REPLIES__;
const id=x=>document.getElementById(x), fmt=x=>x.toLocaleString('en-US');
const btn=data.map((m,i)=>{
 const b=document.createElement('button');b.title='第 '+(i+1)+' 次封存，'+fmt(m.bytes)+' 字节';
 b.setAttribute('aria-label',b.title);b.innerHTML='<i style="height:'+100*m.bytes/Math.max(...data.map(x=>x.bytes))+'%"></i>'+String(i+1).padStart(2,'0');
 b.onclick=()=>show(i);id('chart').append(b);return b;
});
function show(i){
 const m=data[i];btn.forEach((b,j)=>b.setAttribute('aria-pressed',j===i?'true':'false'));
 id('label').textContent='第 '+(i+1)+' 次封存　·　动作位置 '+m.position;
 id('grid').innerHTML=[['正文 / 字节',m.bytes],['保留明细',m.rows],['已关闭至',m.floor],['可用余额',m.balance]].map(([k,v])=>'<div><small>'+k+'</small><b>'+fmt(v)+'</b></div>').join('');
 id('equation').textContent='总额 2,000 = 已关闭用量 '+fmt(m.spent)+' + 保留明细用量 '+fmt(m.openSpend)+' + 可用余额 '+fmt(m.balance);
 id('note').textContent='最后决定序号 '+fmt(m.last)+'　·　已确认至 '+fmt(m.delivered)+'　·　快照分块 '+m.blocks+' 个';
 id('hashes').innerHTML='正文 SHA-256<br><code>'+m.root+'</code><br>已关闭前缀根<br><code>'+m.prefix+'</code>';
}
show(9);
const inputs=[[1,'已关闭的首条请求'],[1008,'已关闭的边界请求'],[1009,'重试原成功请求'],[1024,'重试原拒绝请求'],[1009,'更换意图摘要'],[1026,'跳过未写入的序号'],[1025,'连续的新请求']];
id('results').innerHTML=replies.map(([r,b],i)=>'<tr><td>'+inputs[i][0]+'</td><td>'+inputs[i][1]+'</td><td>'+(Array.isArray(r)?r[0]+' · '+(r[1][0]?'成功':'拒绝'):r)+'</td><td>'+b+'</td></tr>').join('');
</script></html>"""
OUT.mkdir(exist_ok=True,parents=True)
def embed(value):
    return json.dumps(value,separators=(',',':')).replace('<',r'\u003c')
(OUT/'report.html').write_text(template.replace('__SHA__',sha256(source.read_bytes()).hexdigest())
    .replace('__DATA__',embed(metrics)).replace('__REPLIES__',embed(v['retries'])),encoding='utf8')
