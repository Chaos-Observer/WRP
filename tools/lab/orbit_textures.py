"""Build original offline textures. Requires numpy, scipy, Pillow."""
from pathlib import Path
import numpy as np
from scipy.ndimage import map_coordinates, gaussian_filter
from PIL import Image, ImageDraw
out = Path(__file__).resolve().parents[2]/'conformance/python/wrp_lab/orbit'
rng=np.random.default_rng(1107)
w,h=2048,1024
y,x=np.mgrid[:h,:w].astype(np.float32)
def noise(n,u=x,v=y):
    return map_coordinates(rng.standard_normal((n,2*n)).astype('f'), [v*n/h,u*n/h], order=3,mode='grid-wrap')
def fb(base,octaves,decay=.62,u=x,v=y):
    return sum(noise(base<<i,u,v)*decay**i for i in range(octaves))
def save(name,arr):
    Image.fromarray(arr.clip(0,255).astype('uint8')).save(out/name,quality=94)
def sat(t):return np.clip(t,0,1)
def rgb(t,col):return t[:,:,None]*np.array(col,dtype='f')
# Lithosphere, shallows, ice shelves and a separate weather texture.
u=x+fb(6,4)*27
v=y+fb(5,4)*24
z=fb(4,8,.65,u,v)-.58
land=sat(z*14)
ice=sat(abs(y/h-.5)*12-4.9+z*.28)
sea=rgb(1+sat(z+1)*.65,[9,47,99])+rgb(np.exp(-abs(z)*4),[16,87,81])
relief=np.clip(np.gradient(z,axis=1)*1.5,-.5,.5)
soil=rgb(1+relief,[51,93,94])+rgb(sat(z*.47),[62,30,24])+rgb(sat(noise(6)*.6+z*.25),[71,45,21])
surface=sea*rgb(1-land,[1]*3)+soil*rgb(land,[1]*3)+rgb(ice,[210,220,221])
save('sea.jpg',surface)
bands=np.sin(y/h*19)*30
wind=fb(5,4)*17
cloud=fb(11,7,.67,x+bands+wind+v*.1,y+wind*.65)
storm=sat(cloud*.56-.12)+sat(abs(cloud)*.42)*sat(noise(4)*.44+.21)
save('cloud.jpg',storm*241)
lights=sat(land*1.2)*np.exp(-abs(z)*1.7)*sat(fb(14,4)-.35)*sat(noise(512)*1.7)
save('lights.jpg',lights*250+gaussian_filter(lights,3)*210)
# Milky way with dark dust lanes.
warp=fb(4,4)*46
gas=fb(5,8,.7,x+warp,y-warp*.25)
ridge=y/h-.50+.12*np.sin(2*np.pi*x/w)+warp/h*.46
dust=np.exp(-abs(ridge)*11)*sat(.47+gas*.24)
color=rgb(1+gas*.12,[3,8,21])+rgb(dust,[22,47,73])+rgb(dust**2*sat(noise(3)),[60,29,50])
for count,scale in [(23000,1),(620,2)]:
 stars=np.zeros((h,w),'f')
 stars[rng.integers(0,h,count),rng.integers(0,w,count)]=rng.random(count)**3*235
 color+=rgb(stars+gaussian_filter(stars,1)*scale+gaussian_filter(stars,4)*scale,[.79,.89,1])
save('sky.jpg',color)
moon=fb(5,8,.61)
for _ in range(680):
 r=rng.uniform(4,46)**1
 a,b=rng.integers(0,w),rng.integers(0,h)
 region=np.s_[max(0,b-60):b+60,max(0,a-60):a+60]
 distance=np.hypot(x[region]-a,y[region]-b)/r
 moon[region]+=np.exp(-((distance-1)*11)**2)*.6-sat((1-distance)*9)*.4
save('moon.jpg',rgb(moon*.15+1,[146,132,121]))
# Repeating commercial and residential curtain walls, day and emission.
for number in range(3):
 base=Image.new('RGB',(256,512),[(27,49,66),(40,54,78),(60,81,93)][number])
 glow=Image.new('RGB',base.size)
 a,b=ImageDraw.Draw(base),ImageDraw.Draw(glow)
 for j in range(64):
  sw=rng.random()
  for i in range(16):
   px=i*16;py=j*8
   v=int(rng.uniform(24,56))
   a.rectangle((px,py,px+13,py+5),(v,v+14,v+26))
   if rng.random()<.2+sw*.55:
    c=[(120,221,255),(255,181,93),(191,238,248)][number]
    b.rectangle((px,py,px+12,py+3),tuple(int(n*rng.uniform(.38,1)) for n in c))
 for i in range(0,256,64):
  a.rectangle((i,0,i+3,511),(102,121,137))
 for j in range(0,512,128):
  a.rectangle((0,j,255,j+5),(114,135,149))
 base.save(out/f'wall{number}.png')
 glow.save(out/f'lit{number}.png')
