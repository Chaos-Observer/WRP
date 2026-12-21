import * as THREE from './vendor/three.module.min.js';

const $ = id => document.getElementById(id);
const canvas = $('world');
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const mobile = matchMedia('(max-width: 760px)').matches;
const scene = new THREE.Scene();
const camera = new THREE.PerspectiveCamera(mobile ? 58 : 46, innerWidth / innerHeight, .8, 24000);
let renderer;
try {
  renderer = new THREE.WebGLRenderer({canvas, antialias:true, alpha:false, powerPreference:'high-performance'});
} catch (error) {
  $('load-status').textContent = '无法启动 WebGL，请使用支持硬件加速的现代浏览器。';
  throw error;
}
let highQuality = !mobile;
renderer.setPixelRatio(Math.min(devicePixelRatio, highQuality ? 1.7 : 1));
renderer.setSize(innerWidth, innerHeight);
renderer.outputColorSpace = THREE.SRGBColorSpace;
renderer.toneMapping = THREE.ACESFilmicToneMapping;
renderer.toneMappingExposure = 1.15;
const anisotropy = Math.min(renderer.capabilities.getMaxAnisotropy(), 8);
const manager = new THREE.LoadingManager();
let assetFailures = [];
manager.onProgress = (url, loaded, total) => $('load-status').textContent = `载入世界资源 ${loaded} / ${total}`;
manager.onError = url => assetFailures.push(url);
const loader = new THREE.TextureLoader(manager);
function texture(name, color = true) {
  const t = loader.load(name);
  if (color) t.colorSpace = THREE.SRGBColorSpace;
  t.anisotropy = anisotropy;
  return t;
}
scene.background = texture('sky.jpg');
scene.background.mapping = THREE.EquirectangularReflectionMapping;
scene.backgroundIntensity = .65;
scene.add(new THREE.HemisphereLight(0xb2e1fa,0x243745,2.0));
const sunlight = new THREE.DirectionalLight(0xffd6af,3.5);
sunlight.position.set(1000,1200,-700);scene.add(sunlight);
const blueFill = new THREE.DirectionalLight(0x7dc9ff,1.25);blueFill.position.set(-900,180,600);scene.add(blueFill);

let seed=27589;
function random(){seed=(Math.imul(1664525,seed)+1013904223)|0;return(seed>>>0)/4294967296;}
const range=(a,b)=>a+(b-a)*random();
const TAU=Math.PI*2;
const V=(x,y,z)=>new THREE.Vector3(x,y,z);
const clamp=THREE.MathUtils.clamp;
const city = new THREE.Group();scene.add(city);
const metal = new THREE.MeshStandardMaterial({color:0x5d7580,metalness:.68,roughness:.46});
const pale = new THREE.MeshStandardMaterial({color:0xa5b1b4,metalness:.55,roughness:.38});
const dark = new THREE.MeshStandardMaterial({color:0x1b2d3b,metalness:.75,roughness:.39});
const deck = new THREE.MeshStandardMaterial({color:0x435961,metalness:.58,roughness:.64});
const warm = new THREE.MeshStandardMaterial({color:0xc5a477,metalness:.6,roughness:.4});
const cyan = new THREE.MeshBasicMaterial({color:0x9be8e5});
const blue = new THREE.MeshBasicMaterial({color:0x78bad5});
const amber = new THREE.MeshBasicMaterial({color:0xffbd7a});
const green = new THREE.MeshStandardMaterial({color:0x376c51,roughness:.95});
const cube = new THREE.BoxGeometry(1,1,1);
const matrix=new THREE.Matrix4(),quat=new THREE.Quaternion(),scale=new THREE.Vector3();
const batches = new Map();
function box(x,y,z,w,h,d,mat=metal,ry=0){
  if(!batches.has(mat)) batches.set(mat,[]);
  quat.setFromAxisAngle(V(0,1,0),ry);matrix.compose(V(x,y,z),quat,scale.set(w,h,d));
  batches.get(mat).push(matrix.clone());
}
function mesh(geo,mat,pos,parent=city){const o=new THREE.Mesh(geo,mat);if(pos)o.position.copy(pos);parent.add(o);return o;}
function cylinder(x,y,z,r1,r2,h,mat=metal,segments=48,parent=city){return mesh(new THREE.CylinderGeometry(r1,r2,h,segments),mat,V(x,y,z),parent);}
function ring(r,width,y,depth,mat=deck){
  const shape=new THREE.Shape();shape.absarc(0,0,r+width/2,0,TAU,false);
  const hole=new THREE.Path();hole.absarc(0,0,r-width/2,0,TAU,true);shape.holes.push(hole);
  const g=new THREE.ExtrudeGeometry(shape,{depth,bevelEnabled:false,curveSegments:96});
  g.rotateX(-Math.PI/2);return mesh(g,mat,V(0,y-depth,0));
}
function torus(r,tube,y,mat=metal,segments=160){const o=mesh(new THREE.TorusGeometry(r,tube,6,segments),mat,V(0,y,0));o.rotation.x=Math.PI/2;return o;}
function beam(a,b,width,mat=metal){const dir=b.clone().sub(a);const o=mesh(cube,mat,a.clone().add(b).multiplyScalar(.5));o.scale.set(width,dir.length(),width);o.quaternion.setFromUnitVectors(V(0,1,0),dir.normalize());return o;}
function line(points,color=0x96d8da,opacity=.3,parent=city){const g=new THREE.BufferGeometry().setFromPoints(points);const o=new THREE.Line(g,new THREE.LineBasicMaterial({color,transparent:true,opacity}));parent.add(o);return o;}
function arc(r,y,start,end,mat,tube=.45){const points=[];for(let i=0;i<=96;i++){const a=start+(end-start)*i/96;points.push(V(Math.cos(a)*r,y,Math.sin(a)*r));}const c=new THREE.CatmullRomCurve3(points);return mesh(new THREE.TubeGeometry(c,96,tube,4,false),mat);}

// Planetary sphere, moving cloud shell, terrain relief, and scattering approximation.
const planetGroup=new THREE.Group();planetGroup.position.set(-4300,-2500,-4000);scene.add(planetGroup);
const surface=texture('sea.jpg'),night=texture('lights.jpg'),cloudMap=texture('cloud.jpg',false);
const planet = mesh(new THREE.SphereGeometry(3250,112,72),new THREE.MeshStandardMaterial({map:surface,bumpMap:surface,bumpScale:10,roughness:.82,metalness:.05,emissive:0xffb469,emissiveMap:night,emissiveIntensity:.7}),null,planetGroup);
planet.rotation.z=.18;planet.rotation.y=1.7;
const cloud = mesh(new THREE.SphereGeometry(3275,96,64),new THREE.MeshStandardMaterial({color:0xf5ffff,alphaMap:cloudMap,transparent:true,opacity:.69,depthWrite:false,roughness:1}),null,planetGroup);
cloud.rotation.copy(planet.rotation);
const atmosphere = mesh(new THREE.SphereGeometry(3350,96,64),new THREE.ShaderMaterial({uniforms:{color:{value:new THREE.Color(0x489eea)}},vertexShader:`varying vec3 n; varying vec3 v; void main(){vec4 p=modelViewMatrix*vec4(position,1.);n=normalize(normalMatrix*normal);v=normalize(-p.xyz);gl_Position=projectionMatrix*p;}`,fragmentShader:`uniform vec3 color;varying vec3 n;varying vec3 v;void main(){float f=pow(1.-abs(dot(normalize(n),normalize(v))),4.5);gl_FragColor=vec4(color,f*.8);}`,blending:THREE.AdditiveBlending,transparent:true,depthWrite:false}),null,planetGroup);
const moon=mesh(new THREE.SphereGeometry(230,48,32),new THREE.MeshStandardMaterial({map:texture('moon.jpg'),roughness:1}),V(2200,900,-6200),scene);
moon.rotation.y=-.9;

// Original luminous sprite used for navigation lights, ship exhausts, and the distant sun.
const glowCanvas=document.createElement('canvas');glowCanvas.width=glowCanvas.height=128;
const gc=glowCanvas.getContext('2d'),gradient=gc.createRadialGradient(64,64,1,64,64,64);
gradient.addColorStop(0,'rgba(255,255,255,1)');gradient.addColorStop(.08,'rgba(255,255,255,.8)');gradient.addColorStop(.3,'rgba(255,255,255,.14)');gradient.addColorStop(1,'rgba(255,255,255,0)');gc.fillStyle=gradient;gc.fillRect(0,0,128,128);
const glowTexture=new THREE.CanvasTexture(glowCanvas);
function glow(pos,size=8,color=0x92f6e4,parent=city){const s=new THREE.Sprite(new THREE.SpriteMaterial({map:glowTexture,color,transparent:true,blending:THREE.AdditiveBlending,depthWrite:false}));s.position.copy(pos);s.scale.set(size,size,1);parent.add(s);return s;}
glow(V(3400,2600,-7500),900,0xffd6ac,scene);
glow(V(3400,2600,-7500),2300,0xffc398,scene).material.opacity=.26;
const stars=[];for(let i=0;i<2200;i++){const z=range(-1,1),a=range(0,TAU),r=Math.sqrt(1-z*z);stars.push(r*Math.cos(a)*12000,z*12000,r*Math.sin(a)*12000);}
const starGeo=new THREE.BufferGeometry();starGeo.setAttribute('position',new THREE.Float32BufferAttribute(stars,3));
scene.add(new THREE.Points(starGeo,new THREE.PointsMaterial({color:0xc2e4fa,size:2.8,sizeAttenuation:true,transparent:true,opacity:.8})));

// Three load-bearing rings, underslung trusswork and radial transit causeways.
ring(284,56,0,12,deck);ring(185,46,5,11,deck);ring(364,20,-12,7,dark);
for(const [r,y] of [[254,1],[313,1],[161,6],[210,6],[351,-10],[376,-10]]){
 torus(r,1.1,y,pale);torus(r,.43,y+1, r>320?amber:cyan);
}
for(const r of [277,290]){torus(r,.24,.15,amber);}
for(const r of [173,196]){torus(r,.27,5.2,cyan);}
torus(284,5.2,-25,metal);torus(185,4,-18,metal);torus(311,2.3,-11,pale);
for(let i=0;i<56;i++){
 const a=i/56*TAU,c=Math.cos(a),s=Math.sin(a);
 box(c*284,-7,s*284,2.8,12,56,pale,Math.PI/2-a);
 if(i%2===0){beam(V(c*258,-4,s*258),V(c*311,-25,s*311),2.1);beam(V(c*258,-25,s*258),V(c*311,-4,s*311),2.1);}
 box(c*363,-12,s*363,1.1,1.2,22,pale,Math.PI/2-a);
 if(i%4===0){glow(V(c*313,3,s*313),7,0x7ae9ec);glow(V(c*376,-9,s*376),5,0xffb56e);}
}
for(let i=0;i<8;i++){
 const a=i/8*TAU,c=Math.cos(a),s=Math.sin(a);
 box(c*190,-1,s*190,12,8,350,metal,Math.PI/2-a);
 box(c*210,4,s*210,8,.7,300,dark,Math.PI/2-a);
 for(const side of [-1,1]){const off=6*side;beam(V(c*54-s*off,5,s*54+c*off),V(c*376-s*off,5,s*376+c*off),.48,cyan);}
 beam(V(c*45,-45,s*45),V(c*260,-10,s*260),4.2,metal);
}

// Windowed towers are instanced by material to keep the detailed city inexpensive to render.
const walls=[];
for(let i=0;i<3;i++) walls.push(new THREE.MeshStandardMaterial({map:texture(`wall${i}.png`),emissiveMap:texture(`lit${i}.png`),emissive:0xffffff,emissiveIntensity:i===1?.85:1.05,roughness:.5,metalness:.42}));
const buildingRecords=[];
function building(x,z,w,h,d,ry,index){
 box(x,h/2+3,z,w,h,d,walls[index],ry);box(x,h+4,z,w+1.2,2,d+1.2,pale,ry);
 box(x,3,z,w+4,5,d+4,dark,ry);
 const c=Math.cos(ry),s=Math.sin(ry);
 if(h>45){box(x,h+6,z,w*.6,4,d*.55,dark,ry);box(x,h+9,z,1.3,7,1.3,pale);}
 if(h>70){box(x,h*.8,z,w+1,1,d+1,index===1?amber:cyan,ry);}
 if(h>90){box(x-c*w*.3,h*.5,z+s*w*.3,.55,h,.55,cyan,ry);}
 buildingRecords.push({x,z,h});
}
for(let i=0;i<166;i++){
 const a=i/166*TAU+range(-.007,.007);
 if(Math.abs(Math.sin(a))<.055||Math.abs(Math.cos(a))<.055)continue;
 // The western segment is reserved for the ecological district.
 if(a>2.6&&a<3.7)continue;
 const r=range(266,303),x=Math.cos(a)*r,z=Math.sin(a)*r;
 let h=range(18,67);if(i%7===0)h=range(72,126);
 const w=range(8,14),d=range(10,17);
 building(x,z,w,h,d,-a,Math.floor(random()*3));
 if(i%4===0)building(x*.95,z*.95,w*.7,h*.6,d*.75,-a,(i+1)%3);
}
for(let i=0;i<90;i++){
 const a=i/90*TAU+range(-.009,.009),r=range(174,201);
 if(i%11===0)continue;
 building(Math.cos(a)*r,Math.sin(a)*r,range(8,13),range(15,i%6===0?106:53),range(10,16),-a,i%3);
}

// The Nexus. A terraced hub with four stabilizing pylons, observation decks, and a mast.
cylinder(0,-8,0,48,53,20,dark,64);cylinder(0,7,0,40,45,12,pale,64);
cylinder(0,29,0,28,34,38,walls[0],8);cylinder(0,57,0,24,29,18,dark,8);
cylinder(0,98,0,18,23,71,walls[0],8);cylinder(0,143,0,17,19,14,pale,8);
cylinder(0,169,0,10,15,39,walls[2],8);cylinder(0,194,0,9,11,9,warm,8);
cylinder(0,216,0,1,3,36,pale,12);glow(V(0,237,0),14,0xffb980);
for(const [r,y] of [[48,5],[36,47],[29,67],[29,130],[23,150],[15,190]]){
 cylinder(0,y,0,r,r,3,metal,64);torus(r,.65,y+1.7,cyan);
}
for(let i=0;i<4;i++){
 const a=i/4*TAU+Math.PI/4,c=Math.cos(a),s=Math.sin(a);
 cylinder(c*48,26,s*48,8,12,52,walls[1],6);cylinder(c*48,56,s*48,9,9,5,pale,6);
 beam(V(c*48,25,s*48),V(c*20,100,s*20),3,metal);
 beam(V(c*48,-1,s*48),V(c*99,-14,s*99),6,metal);
 box(c*60,1,s*60,19,2,19,warm,a);
}
const hubHalo=torus(59,.7,78,amber,128);hubHalo.rotation.z=.12;

// Biosphere. Transparent structural domes protect terraced planted platforms.
const glass=new THREE.MeshPhysicalMaterial({color:0x77bdb5,metalness:.12,roughness:.13,transparent:true,opacity:.16,side:THREE.DoubleSide,depthWrite:false});
const domeLocations=[[-281,32,-5],[-268,23,50],[-264,22,-59]];
for(const [x,r,z] of domeLocations){
 cylinder(x,5,z,r+3,r+5,10,pale,48);cylinder(x,11,z,r-1,r-1,2,green,48);
 const dome=mesh(new THREE.SphereGeometry(r,36,20,0,TAU,0,Math.PI/2),glass,V(x,12,z));
 for(let n=0;n<8;n++){
  const pts=[],a=n/8*TAU;
  for(let j=0;j<=32;j++){const p=j/32*Math.PI;pts.push(V(x+Math.cos(a)*Math.cos(p)*r,12+Math.sin(p)*r,z+Math.sin(a)*Math.cos(p)*r));}
  line(pts,0x9ecbc1,.6);
 }
 for(const theta of [.45,.85,1.2]){const rr=Math.sin(theta)*r,yy=12+Math.cos(theta)*r;const pts=[];for(let k=0;k<=64;k++){const a=k/64*TAU;pts.push(V(x+Math.cos(a)*rr,yy,z+Math.sin(a)*rr));}line(pts,0x9ecbc1,.4);}
 for(let n=0;n<22;n++){
  const a=random()*TAU,rr=Math.sqrt(random())*(r-5),tx=x+Math.cos(a)*rr,tz=z+Math.sin(a)*rr,h=range(3,8);
  cylinder(tx,12+h/2,tz,.35,.5,h,warm,5);
  mesh(new THREE.IcosahedronGeometry(h*.55,1),green,V(tx,12+h,tz));
 }
 glow(V(x,13,z),r*.9,0xa4e7a6).material.opacity=.2;
}
// Garden water channels and the observation pier.
box(-329,-1,0,38,6,91,pale);box(-331,2.2,0,23,.3,73,new THREE.MeshStandardMaterial({color:0x1d8f9b,metalness:.75,roughness:.2,emissive:0x10383c}));
box(-355,5,0,4,2,94,cyan);box(-345,1,80,70,5,12,deck);

// Starport. Radiating berths have floodlit taxi lanes, gantries, and parked craft.
box(373,-7,0,135,14,116,deck);box(374,.5,0,133,1,112,dark);
for(const z of [-43,-14,15,44]){
 box(420,0,z,107,8,18,pale);box(422,4.2,z,104,.3,12,deck);
 for(const sign of [-1,1]){box(423,4.5,z+sign*8,103,.4,.7,sign===1?amber:cyan);}
 for(let i=0;i<9;i++)box(382+i*10,4.5,z,3,.15,.4,amber);
 box(377,20,z+9,3,36,3,pale);box(386,38,z+9,22,2,2,pale);
 glow(V(398,37,z+9),7,0xffd4a0);
}
building(350,-68,20,72,18,.4,1);box(350,68,-68,34,10,28,dark,.4);box(350,72,-68,35,1,29,cyan,.4);
const signGroup=new THREE.Group();city.add(signGroup);
// Exterior solar wings and radiator fins make energy and heat infrastructure visible.
const solar=new THREE.MeshStandardMaterial({color:0x1f415d,metalness:.8,roughness:.35});
for(const sign of [-1,1]){
 const z=sign*400;
 box(-25,-24,z,80,6,24,metal);
 for(let i=0;i<7;i++){
  const x=(i-3)*21;box(x,-21,z+sign*42,18,1,98,solar);
  for(let k=0;k<10;k++)box(x,-20.4,z+sign*(k*9-1),18,.16,.5,pale);
  box(x-9,-20.3,z+sign*42,.4,.2,98,pale);
 }
 beam(V(0,-26,sign*310),V(0,-24,z),4,pale);
}
for(let i=0;i<22;i++){const a=i/22*TAU;box(Math.cos(a)*307,-42,Math.sin(a)*307,2,27,17,dark,-a);}
// External engineering details, communications arrays, and thousands of individual windows.
for(let i=0;i<70;i++){
 const a=random()*TAU,r=range(321,340);if(Math.abs(Math.sin(a))<.2)continue;
 box(Math.cos(a)*r,-14,Math.sin(a)*r,range(4,9),range(2,5),range(5,12),i%4===0?warm:metal,-a);
}
for(const [x,z] of [[115,-110],[-108,115]]){
 cylinder(x,12,z,3,5,24,pale,12);
 const dish=mesh(new THREE.SphereGeometry(12,24,12,0,TAU,0,.9),metal,V(x,29,z));dish.rotation.z=.6;
 beam(V(x,29,z),V(x+4,40,z),.6,pale);glow(V(x+4,40,z),5,0xffa97e);
}

// Flush all static box instances after construction.
for(const [material,transforms] of batches){const instance=new THREE.InstancedMesh(cube,material,transforms.length);transforms.forEach((m,i)=>instance.setMatrixAt(i,m));instance.instanceMatrix.needsUpdate=true;city.add(instance);}

const ships=[];
function ship(size=1,color=0xb9c2c1){
 const g=new THREE.Group(),hull=new THREE.MeshStandardMaterial({color,metalness:.65,roughness:.35});
 const body=mesh(new THREE.CapsuleGeometry(1.1,6,3,8),hull,null,g);body.rotation.x=Math.PI/2;
 const nose=mesh(new THREE.ConeGeometry(1.08,3.3,8),hull,V(0,0,-5),g);nose.rotation.x=-Math.PI/2;
 mesh(new THREE.SphereGeometry(.85,12,8),new THREE.MeshStandardMaterial({color:0x143e55,metalness:.9,roughness:.2,emissive:0x17475e,emissiveIntensity:.5}),V(0,.65,-2.3),g).scale.set(.85,.5,1.8);
 const wingShape=new THREE.Shape();wingShape.moveTo(-1,1);wingShape.lineTo(-5.5,3.3);wingShape.lineTo(-4.9,4.4);wingShape.lineTo(1,3.5);wingShape.lineTo(1,-2);wingShape.closePath();
 const wingGeo=new THREE.ExtrudeGeometry(wingShape,{depth:.25,bevelEnabled:false});wingGeo.rotateX(Math.PI/2);
 mesh(wingGeo,hull,null,g);const right=mesh(wingGeo,hull,null,g);right.scale.x=-1;
 for(const x of [-2,2]){
  const pod=mesh(new THREE.CylinderGeometry(.65,.85,3.3,8),dark,V(x,-.5,2.7),g);pod.rotation.x=Math.PI/2;
  const exhaust=glow(V(x,-.5,4.6),4.2,0x83d9ff,g);exhaust.scale.y=2.5;
 }
 glow(V(-5.3,-.1,3.1),1.7,0xff926c,g);glow(V(5.3,-.1,3.1),1.7,0x8afbd8,g);
 g.scale.setScalar(size);city.add(g);return g;
}
for(let i=0;i<15;i++){
 const g=ship(range(.6,1.5),i%3===0?0xba9874:0xb1c1c5);
 ships.push({g,phase:i/15*TAU,r:range(325,355),y:range(35,62),rate:range(.018,.035)*(i%3===0?-1:1)});
}
for(let i=0;i<4;i++){const g=ship(1.9,i%2===0?0xc0b194:0xa6b9bd);g.position.set(422,10,[-43,-14,15,44][i]);g.rotation.y=-Math.PI/2;}
const courier=ship(2.5,0xb3c5c8);

// Rail pods follow the inner loop. Their scale reflects short urban transit journeys.
const pods=[];
for(let i=0;i<9;i++){
 const g=new THREE.Group();city.add(g);
 const b=mesh(new THREE.BoxGeometry(3.2,2.6,11),pale,null,g);b.position.y=1.3;
 mesh(new THREE.BoxGeometry(3.3,.9,8),cyan,V(0,1.7,0),g);
 pods.push({g,phase:i/9*TAU});
}

const overviewPos=mobile?V(1090,750,1220):V(825,565,980);
const overviewTarget=mobile?V(-30,30,20):V(-190,48,155);
const destinations={
 overview:{name:'星城全景',pos:overviewPos,target:overviewTarget,mark:V(0,110,0),detail:'你已抵达雾岬轨道城。欢迎自由探索。'},
 garden:{name:'穹顶花园',pos:V(-405,103,174),target:V(-277,20,1),mark:V(-281,48,-5),detail:'生态穹顶 · 环绕花园与观景水道'},
 core:{name:'中央枢纽',pos:V(138,181,196),target:V(0,98,0),mark:V(0,201,0),detail:'中央枢纽 · 轨道城的公共交汇中心'},
 port:{name:'远航星港',pos:V(545,119,203),target:V(386,10,0),mark:V(420,20,0),detail:'远航星港 · 四座泊位与城市进出通道'},
 habitat:{name:'晨光居住环',pos:V(142,156,-407),target:V(5,36,-270),mark:V(0,70,-281),detail:'晨光居住环 · 多层居住区与环线交通'}
};
camera.position.copy(overviewPos);camera.lookAt(overviewTarget);
let focus=overviewTarget.clone(),activeDestination='overview',travel=null,tour=false,tourNextAt=0,tourIndex=0;
let time=0,paused=reduced,lastFrame=performance.now(),frames=0,fpsTime=0,fps=0;
let direction=new THREE.Vector3(),lookEuler=new THREE.Euler(0,0,0,'YXZ');
let toastTimer;
function toast(message){$('toast').textContent=message;$('toast').classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').classList.remove('show'),4200);}
function updateTour(){
 $('tour').firstElementChild.textContent=tour?'正在自动漫游':'开始星城漫游';
 $('tour-stop').hidden=!tour;
}
function cancelTravel(){if(travel||tour){travel=null;tour=false;updateTour();}document.body.classList.add('flying');$('flight-mode').textContent='自由飞行';}
function goTo(id,automatic=false){
 const dest=destinations[id];if(!automatic){tour=false;updateTour();}
 activeDestination=id;
 travel={from:camera.position.clone(),to:dest.pos.clone(),fromQ:camera.quaternion.clone(),elapsed:0,duration:reduced?.1:4.5};
 const fake=camera.clone();fake.position.copy(dest.pos);fake.lookAt(dest.target);travel.toQ=fake.quaternion.clone();
 focus.copy(dest.target);
 document.querySelectorAll('.destination').forEach(el=>el.classList.toggle('selected',el.dataset.dest===id));
 document.body.classList.toggle('flying',id!=='overview');
 $('flight-mode').textContent=tour?'自动漫游':'航点导航';
 toast(dest.detail);
}
document.querySelectorAll('[data-dest]').forEach(el=>el.addEventListener('click',()=>goTo(el.dataset.dest)));
$('home').onclick=()=>goTo('overview');$('explore').onclick=()=>goTo('overview');
function toggleTour(){
 tour=!tour;updateTour();
 if(tour){tourIndex=1;goTo(Object.keys(destinations)[tourIndex],true);}
 else{travel=null;$('flight-mode').textContent='观景模式';toast('自动漫游已结束');}
}
$('tour').onclick=toggleTour;$('tour-stop').onclick=toggleTour;
function togglePause(){paused=!paused;$('pause').innerHTML=paused?'▷ <span>继续</span>':'Ⅱ <span>暂停</span>';toast(paused?'视觉模拟已暂停，仍可自由飞行':'视觉模拟已继续');}
if(paused)$('pause').innerHTML='▷ <span>继续</span>';
$('pause').onclick=togglePause;
function toggleClean(){document.body.classList.toggle('clean');$('restore-ui').hidden=!document.body.classList.contains('clean');}
$('clean').onclick=toggleClean;$('restore-ui').onclick=toggleClean;
$('quality').onclick=()=>{highQuality=!highQuality;renderer.setPixelRatio(Math.min(devicePixelRatio,highQuality?1.7:1));$('quality').textContent=highQuality?'HD':'流畅';toast(highQuality?'高清渲染已开启':'已切换到流畅渲染');};
for(const id of ['info','help']){
 $(id==='info'?'about-open':'help-open').onclick=()=>$(id).showModal();
 $(id+'-close').onclick=()=>$(id).close();
 $(id).addEventListener('click',e=>{if(e.target===$(id)){const r=$(id).getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)$(id).close();}});
}

// Fly camera. Camera intent remains local to this browser and never consumes trial credits.
const keys=new Set();let drag=null,joy={x:0,y:0},lift=0;
function dialogOpen(){return $('help').open||$('info').open;}
window.addEventListener('keydown',e=>{
 if(dialogOpen())return;
 if(['Tab',' ','ArrowUp','ArrowDown','ArrowLeft','ArrowRight'].includes(e.key))e.preventDefault();
 const k=e.key.toLowerCase();keys.add(k);
 if(e.repeat)return;
 if(k==='h')goTo('overview');if(k==='p')togglePause();if(k==='tab')toggleClean();
 if(['w','a','s','d','q','e','arrowup','arrowdown','arrowleft','arrowright'].includes(k))cancelTravel();
});
window.addEventListener('keyup',e=>keys.delete(e.key.toLowerCase()));
window.addEventListener('blur',()=>{keys.clear();drag=null;joy={x:0,y:0};lift=0;});
canvas.addEventListener('pointerdown',e=>{if(e.button!==0)return;cancelTravel();canvas.focus({preventScroll:true});drag={x:e.clientX,y:e.clientY,id:e.pointerId};canvas.setPointerCapture(e.pointerId);});
canvas.addEventListener('pointermove',e=>{
 if(!drag||e.pointerId!==drag.id)return;
 lookEuler.setFromQuaternion(camera.quaternion,'YXZ');lookEuler.y-=(e.clientX-drag.x)*.003;lookEuler.x=clamp(lookEuler.x-(e.clientY-drag.y)*.003,-Math.PI*.49,Math.PI*.49);camera.quaternion.setFromEuler(lookEuler);drag.x=e.clientX;drag.y=e.clientY;
});
function endDrag(){drag=null;}canvas.addEventListener('pointerup',endDrag);canvas.addEventListener('pointercancel',endDrag);
canvas.addEventListener('wheel',e=>{e.preventDefault();cancelTravel();camera.getWorldDirection(direction);camera.position.addScaledVector(direction,-clamp(e.deltaY,-120,120)*.24);}, {passive:false});
const joystick=$('joystick');
function setJoystick(e){const r=joystick.getBoundingClientRect();joy.x=clamp((e.clientX-r.left-r.width/2)/28,-1,1);joy.y=clamp((e.clientY-r.top-r.height/2)/28,-1,1);joystick.firstElementChild.style.transform=`translate(${joy.x*20}px,${joy.y*20}px)`;}
joystick.addEventListener('pointerdown',e=>{cancelTravel();joystick.setPointerCapture(e.pointerId);setJoystick(e);});
joystick.addEventListener('pointermove',e=>{if(joystick.hasPointerCapture(e.pointerId))setJoystick(e);});
for(const type of ['pointerup','pointercancel','lostpointercapture'])joystick.addEventListener(type,()=>{joy={x:0,y:0};joystick.firstElementChild.style.transform='';});
for(const [id,sign] of [['lift-up',1],['lift-down',-1]]){const b=$(id);b.addEventListener('pointerdown',e=>{cancelTravel();b.setPointerCapture(e.pointerId);lift=sign;});for(const t of ['pointerup','pointercancel','lostpointercapture'])b.addEventListener(t,()=>lift=0);}

const radarCamera=$('radar-camera');
const markerPosition=new THREE.Vector3(),oldPosition=camera.position.clone();
function frame(now){
 requestAnimationFrame(frame);
 const elapsed=Math.max(0,(now-lastFrame)/1000),dt=Math.min(elapsed,.05);lastFrame=now;
 if(document.hidden)return;
 if(!paused)time+=dt;
 oldPosition.copy(camera.position);
 if(travel){
  travel.elapsed+=Math.min(elapsed,.25);const t=clamp(travel.elapsed/travel.duration,0,1),s=t*t*(3-2*t);
  camera.position.lerpVectors(travel.from,travel.to,s);camera.quaternion.slerpQuaternions(travel.fromQ,travel.toQ,s);
  // A short, smooth rise avoids diving through the city center on long camera transfers.
  camera.position.y+=Math.sin(Math.PI*t)*Math.min(100,travel.from.distanceTo(travel.to)*.12);
  if(t===1){travel=null;tourNextAt=now+8500;$('flight-mode').textContent=tour?'自动漫游':'观景模式';}
 } else if(tour&&now>tourNextAt){tourIndex=(tourIndex+1)%5;goTo(Object.keys(destinations)[tourIndex],true);}
 if(!dialogOpen()){
  const f=(keys.has('w')||keys.has('arrowup')?1:0)-(keys.has('s')||keys.has('arrowdown')?1:0)-joy.y;
  const s=(keys.has('d')||keys.has('arrowright')?1:0)-(keys.has('a')||keys.has('arrowleft')?1:0)+joy.x;
  const u=(keys.has('e')?1:0)-(keys.has('q')?1:0)+lift;
  if(f||s||u){const move=V(s,u,-f);if(move.length()>1)move.normalize();move.applyQuaternion(camera.quaternion);camera.position.addScaledVector(move,(keys.has('shift')?150:48)*dt);}
 }
 // Bound the demo exploration volume while allowing the full city to be inspected.
 if(camera.position.length()>8500){camera.position.setLength(8500);}
 planet.rotation.y=1.7+time*.0008;cloud.rotation.y=1.7+time*.0012;
 for(const {g,phase,r,y,rate} of ships){const a=phase+time*rate;g.position.set(Math.cos(a)*r,y+Math.sin(a*3+phase)*5,Math.sin(a)*r);g.rotation.y=-a+(rate>0?-Math.PI/2:Math.PI/2);g.rotation.z=Math.sin(a*2)*.07;}
 const ca=time*.035;courier.position.set(Math.cos(ca)*670,145+Math.sin(ca*.7)*30,Math.sin(ca)*490);courier.rotation.y=-ca-Math.PI/2;
 for(const {g,phase} of pods){const a=phase+time*.065;g.position.set(Math.cos(a)*185,7,Math.sin(a)*185);g.rotation.y=-a-Math.PI/2;}
 hubHalo.rotation.z=.12+Math.sin(time*.2)*.025;
 renderer.render(scene,camera);
 frames++;fpsTime+=dt;
 if(fpsTime>.5){
  fps=Math.round(frames/fpsTime);frames=0;fpsTime=0;
  $('altitude').textContent=Math.round(camera.position.y*4).toLocaleString();
  $('coords').textContent=`${Math.round(camera.position.x*4)} · ${Math.round(camera.position.z*4)}`;
  $('render-status').textContent=`${fps} FPS · ${paused?'视觉已暂停':'实时渲染'}`;
  $('clock').textContent=new Date().toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit',timeZone:'UTC'})+' UTC';
 }
 $('speed').textContent=Math.round(camera.position.distanceTo(oldPosition)/Math.max(dt,.001)*4);
 const rx=82+clamp(camera.position.x/9,-69,69),rz=82+clamp(camera.position.z/9,-69,69);camera.getWorldDirection(direction);
 radarCamera.setAttribute('transform',`translate(${rx} ${rz}) rotate(${Math.atan2(direction.x,-direction.z)*180/Math.PI})`);
 const dest=destinations[activeDestination];markerPosition.copy(dest.mark).project(camera);
 const marker=$('scene-marker');
 if(markerPosition.z>0&&markerPosition.z<1&&Math.abs(markerPosition.x)<.85&&Math.abs(markerPosition.y)<.68&&!drag){marker.style.left=(markerPosition.x*.5+.5)*innerWidth+'px';marker.style.top=(-markerPosition.y*.5+.5)*innerHeight+'px';marker.style.opacity='.8';$('marker-text').textContent=activeDestination==='overview'?'中央枢纽':dest.name;$('marker-dist').textContent=(camera.position.distanceTo(dest.mark)*4/1000).toFixed(1)+' km';}else marker.style.opacity='0';
 // Read-only observability for UI verification and future scene adapters.
 window.wrpOrbit={ready:true,destination:activeDestination,traveling:!!travel,tour,paused,fps,position:camera.position.toArray(),objects:renderer.info.render.calls,triangles:renderer.info.render.triangles,assetFailures:[...assetFailures]};
}
manager.onLoad=()=>{
 $('loading').classList.add('done');
 if(assetFailures.length)toast('部分纹理载入失败，可刷新页面重试');
 $('load-status').textContent='已抵达';
};
requestAnimationFrame(frame);
document.addEventListener('visibilitychange',()=>{lastFrame=performance.now();keys.clear();});
window.addEventListener('resize',()=>{camera.aspect=innerWidth/innerHeight;camera.updateProjectionMatrix();renderer.setSize(innerWidth,innerHeight);});
canvas.addEventListener('webglcontextlost',e=>{e.preventDefault();$('loading').classList.remove('done');$('load-status').textContent='图形上下文中断，请刷新页面重新进入。';});

let pollBusy=false;
async function poll(){
 if(pollBusy||document.hidden)return;pollBusy=true;
 try{
  const response=await fetch('/state',{signal:AbortSignal.timeout(6000)});
  if(!response.ok)throw new Error('offline');const state=await response.json();
  $('connection').textContent=`个人节点 ${state.actor.toUpperCase()}`;$('connection-dot').classList.remove('off');
  $('version').textContent=`世界版本 v${state.version} · 写入 ${state.writer.toUpperCase()}`;
 }catch{ $('connection').textContent='节点暂不可达';$('connection-dot').classList.add('off');$('version').textContent='离线观景 · 节点待连接';}
 finally{pollBusy=false;}
}
poll();setInterval(poll,5000);
