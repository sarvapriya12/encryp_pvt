// Renders scene.html to a silent video: node render.mjs <out.mp4>
//   node render.mjs --stills <t1,t2,...> <outdir>    still frames
//   node render.mjs --events <out.json>              sound cues for audio.mjs
// Needs Microsoft Edge or Chrome (EDGE env var), ffmpeg on PATH, and a static server for the repository root on PORT (default 8765).
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';

const EDGE = process.env.EDGE || 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const URL = `http://127.0.0.1:${process.env.PORT || 8765}/tools/demo-video/scene.html`;
const FPS = 30;
const args = process.argv.slice(2);

const browser = await chromium.launch({ executablePath: EDGE, args: ['--hide-scrollbars', '--force-device-scale-factor=1'] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
page.on('pageerror', e => { console.error('page error:', e.message); process.exit(1); });
await page.goto(URL);
await page.evaluate(() => window.ready);
const duration = await page.evaluate(() => window.DURATION);

if (args[0] === '--events') {
  writeFileSync(args[1], JSON.stringify({ duration, events: await page.evaluate(() => window.events()) }));
} else if (args[0] === '--stills') {
  const out = args[2]; mkdirSync(out, { recursive: true });
  for (const t of args[1].split(',').map(Number)) {
    await page.evaluate(t => seek(t), t);
    writeFileSync(`${out}/still-${String(t).replace('.', '_')}.png`, await page.screenshot({ type: 'png' }));
  }
} else {
  const out = args[0];
  const ff = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'image2pipe', '-framerate', String(FPS), '-vcodec', 'mjpeg', '-i', '-',
    '-c:v', 'libx264', '-preset', 'slower', '-crf', '20', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', out], { stdio: ['pipe', 'inherit', 'inherit'] });
  const done = new Promise(r => ff.on('close', r));
  const total = Math.round(duration * FPS);
  for (let f = 0; f < total; f++) {
    await page.evaluate(t => seek(t), f / FPS);
    const buf = await page.screenshot({ type: 'jpeg', quality: 94 });
    if (!ff.stdin.write(buf)) await new Promise(r => ff.stdin.once('drain', r));
    if (f % 150 === 0) console.log(`frame ${f}/${total}`);
  }
  ff.stdin.end();
  await done;
  console.log('wrote', out);
}
await browser.close();
