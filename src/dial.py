import math,cairosvg
def draw(icon):
 s='<svg xmlns="http://www.w3.org/2000/svg" width="270" height="270"><defs><linearGradient id="brass" x2="0.35" y2="1"><stop stop-color="#55341b"/><stop offset=".18" stop-color="#ffdf92"/><stop offset=".46" stop-color="#a86932"/><stop offset=".68" stop-color="#ffdc99"/><stop offset="1" stop-color="#795024"/></linearGradient><radialGradient id="ivory"><stop stop-color="#ffebba"/><stop offset=".9" stop-color="#e7c68c"/><stop offset="1" stop-color="#9e7646"/></radialGradient></defs>'
 for r,c in [(134,'#090d0d'),(130,'url(#brass)'),(126,'#392211'),(124,'url(#brass)'),(118,'#392211'),(115,'url(#brass)'),(112,'#26160f'),(110,'url(#ivory)' if not icon else '#1c2829')]:
  s+=f'<circle cx="135" cy="135" r="{r}" fill="{c}"/>'
 if icon:
  s+='<path d="M56 202 L132 48 L207 202 L172 202 L132 114 L91 202Z" fill="#ffbf59"/><path d="M42 146H92L112 113L139 170L160 139H223" stroke="#ffe0a6" stroke-width="9" fill="none"/>'
 else:
  for i in range(51):
   a=math.radians(155+230*i/50)
   def p(r):return f'{135+r*math.cos(a)} {135+r*math.sin(a)}'
   s+=f'<path d="M{p(101)} L{p(87 if i%5==0 else 94)}" stroke="{"#a64322" if i>=45 else "#4b301a"}" stroke-width="{2 if i%5==0 else 1}"/>'
   if not i%10:
    x,y=p(70).split()
    s+=f'<text x="{x}" y="{float(y)+5}" text-anchor="middle" fill="#493018" font-family="DejaVu Serif" font-size="15" font-weight="bold">{i*10}</text>'
  s+='<rect x="79" y="169" width="112" height="40" rx="6" stroke="#8c5d27" stroke-width="3" fill="#191713"/><text x="135" y="225" text-anchor="middle" font-family="DejaVu Serif" font-size="10" letter-spacing="2" fill="#45311c">WINDOWS</text>'
  for x in [65,205]:
   s+=f'<circle cx="{x}" cy="189" r="5" fill="url(#brass)" stroke="#48260d"/><path d="M{x-4} 187l8 4" stroke="#391e09" stroke-width="2"/>'
 cairosvg.svg2png(bytestring=(s+'</svg>').encode(),write_to='icon.png' if icon else 'dial.png',scale=2)
draw(False)
draw(True)
