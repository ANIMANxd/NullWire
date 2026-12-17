/**
 * Locally bundled demo sample media. Everything is an inline SVG data URI, so
 * demo previews never make network requests and never allocate object URLs.
 */
export interface DemoMediaAsset {
  key: string;
  name: string;
  sizeLabel: string;
  alt: string;
  src: string;
}

function svgUri(svg: string): string {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg.trim())}`;
}

const sunrise = svgUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420">
  <rect width="640" height="420" fill="#162235"/>
  <rect y="245" width="640" height="175" fill="#23364b"/>
  <circle cx="438" cy="130" r="64" fill="#f4b267"/>
  <path d="M0 300 L170 190 L295 280 L405 205 L640 320 L640 420 L0 420 Z" fill="#2f4a56"/>
  <path d="M0 345 L150 270 L280 340 L440 285 L640 370 L640 420 L0 420 Z" fill="#1e3444"/>
  <path d="M0 376 L180 332 L360 388 L540 344 L640 380 L640 420 L0 420 Z" fill="#12242e"/>
  <rect x="60" y="70" width="130" height="8" rx="4" fill="#8aa0b2" opacity=".65"/>
  <rect x="92" y="92" width="86" height="7" rx="3.5" fill="#8aa0b2" opacity=".4"/>
</svg>
`);

const studio = svgUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420">
  <rect width="640" height="420" fill="#e7e1d6"/>
  <rect x="58" y="48" width="220" height="300" fill="#f7f4ee" stroke="#c8c0b4" stroke-width="10"/>
  <rect x="92" y="88" width="150" height="92" fill="#f0a35e"/>
  <path d="M92 180 L150 132 L198 164 L242 126 L242 180 Z" fill="#3f6b68"/>
  <rect x="92" y="204" width="120" height="10" rx="5" fill="#3a3c40"/>
  <rect x="92" y="224" width="86" height="8" rx="4" fill="#9b978f"/>
  <rect x="330" y="78" width="250" height="232" fill="#f7f4ee" stroke="#c8c0b4" stroke-width="10"/>
  <circle cx="420" cy="176" r="44" fill="#d76e53"/>
  <path d="M356 254 Q448 198 548 254 L548 296 L356 296 Z" fill="#4d6b8a"/>
  <rect x="356" y="194" width="130" height="10" rx="5" fill="#3a3c40"/>
  <rect x="356" y="214" width="90" height="8" rx="4" fill="#9b978f"/>
  <rect x="44" y="366" width="552" height="20" rx="10" fill="#c8bfb2"/>
</svg>
`);

const trek = svgUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420">
  <rect width="640" height="420" fill="#a9cbe0"/>
  <circle cx="112" cy="86" r="40" fill="#fff1c4"/>
  <path d="M0 320 L140 148 L245 285 L340 100 L470 274 L560 176 L640 286 L640 420 L0 420 Z" fill="#5c7f74"/>
  <path d="M340 100 L392 172 L364 196 L342 166 L314 190 L285 168 Z" fill="#f4f6f2"/>
  <path d="M0 356 L165 292 L330 354 L495 300 L640 352 L640 420 L0 420 Z" fill="#35594a"/>
  <path d="M80 420 C160 372 250 364 340 356 C430 348 512 350 600 386 L600 420 Z" fill="#c9a577"/>
</svg>
`);

const chai = svgUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420">
  <rect width="640" height="420" fill="#26313f"/>
  <rect x="40" y="34" width="560" height="290" rx="18" fill="#31465d"/>
  <path d="M70 40 L70 130 M130 28 L130 122 M190 36 L190 142 M250 24 L250 118 M505 32 L505 128 M565 40 L565 140" stroke="#b9d3e5" stroke-width="3" opacity=".45"/>
  <rect x="0" y="324" width="640" height="96" fill="#6f4a36"/>
  <ellipse cx="320" cy="352" rx="150" ry="24" fill="#4a2f23" opacity=".55"/>
  <path d="M205 218 H435 L416 344 Q320 376 224 344 Z" fill="#e8ded1"/>
  <ellipse cx="320" cy="218" rx="115" ry="32" fill="#b46a3c"/>
  <ellipse cx="320" cy="218" rx="91" ry="22" fill="#8c4a28"/>
  <path d="M432 236 Q512 236 500 292 Q488 332 416 322" fill="none" stroke="#e8ded1" stroke-width="22"/>
  <path d="M270 166 C256 142 286 132 274 108 M320 160 C306 136 336 126 324 102 M370 166 C356 142 386 132 374 108" fill="none" stroke="#e6d7c8" stroke-width="8" stroke-linecap="round" opacity=".75"/>
  <rect x="214" y="64" width="12" height="70" rx="6" fill="#e8ded1" opacity=".55"/>
</svg>
`);

const poster = svgUri(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 420">
  <rect width="640" height="420" fill="#1b2029"/>
  <rect x="54" y="42" width="532" height="336" fill="#12161d" stroke="#3a4250" stroke-width="2"/>
  <circle cx="474" cy="138" r="70" fill="#22c55e"/>
  <circle cx="474" cy="138" r="42" fill="#12161d"/>
  <path d="M474 102 L497 126 L474 174 L451 126 Z" fill="#f4f5f7"/>
  <rect x="92" y="92" width="220" height="22" rx="4" fill="#f4f5f7"/>
  <rect x="92" y="126" width="154" height="14" rx="4" fill="#8e95a2"/>
  <rect x="92" y="252" width="150" height="10" rx="4" fill="#8e95a2"/>
  <rect x="92" y="274" width="112" height="10" rx="4" fill="#5f6774"/>
  <rect x="92" y="320" width="456" height="1" fill="#3a4250"/>
  <rect x="92" y="338" width="90" height="8" rx="4" fill="#22c55e"/>
  <rect x="458" y="338" width="90" height="8" rx="4" fill="#5f6774"/>
</svg>
`);

export const DEMO_MEDIA: Record<string, DemoMediaAsset> = {
  sunrise: { key: 'sunrise', name: 'morning-light.svg', sizeLabel: '18 KB', alt: 'Illustration of sunrise over layered hills', src: sunrise },
  studio: { key: 'studio', name: 'print-proofs.svg', sizeLabel: '22 KB', alt: 'Illustration of framed print proofs in a studio', src: studio },
  trek: { key: 'trek', name: 'ridgeline.svg', sizeLabel: '26 KB', alt: 'Illustration of a mountain ridge trail', src: trek },
  chai: { key: 'chai', name: 'chai-by-window.svg', sizeLabel: '20 KB', alt: 'Illustration of a cup of chai on a rainy evening', src: chai },
  poster: { key: 'poster', name: 'launch-poster-v3.svg', sizeLabel: '24 KB', alt: 'Illustration of a dark poster layout with green mark', src: poster },
};

export const DEMO_MEDIA_ORDER = ['sunrise', 'studio', 'trek', 'chai', 'poster'] as const;

export const DEMO_FILE_SAMPLE = {
  name: 'trek-packing-list.txt',
  sizeLabel: '2.1 KB',
  content: `Weekend Trek — packing list

- Water: 2 litres minimum
- Light rain shell
- Trail shoes + spare socks
- Headlamp and small power bank
- Sunscreen and a warm layer
- Shared snacks: oranges, trail mix, sandwiches

Meet at the north gate at 5:45 am. Coffee stop afterwards.`,
} as const;
