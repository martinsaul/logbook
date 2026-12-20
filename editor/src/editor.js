// Logbook admin editor: TipTap WYSIWYG over canonical Markdown.
import { Editor } from '@tiptap/core';
import StarterKit from '@tiptap/starter-kit';
import Image from '@tiptap/extension-image';
import Placeholder from '@tiptap/extension-placeholder';
import { Markdown } from '@tiptap/markdown';

const form = document.getElementById('post-form');
const source = document.getElementById('body');
const mount = document.getElementById('editor');
const toolbar = document.getElementById('toolbar');
const csrf = document.querySelector('meta[name="csrf"]').content;
const status = document.getElementById('editor-status');

const editor = new Editor({
  element: mount,
  extensions: [
    StarterKit.configure({ heading: { levels: [2, 3, 4] }, link: { openOnClick: false, autolink: true } }),
    Image.configure({ inline: false }),
    Placeholder.configure({ placeholder: 'Tell the story. Paste or drop images anywhere.' }),
    Markdown,
  ],
  content: source.value,
  contentType: 'markdown',
  editorProps: {
    handlePaste: (_view, event) => uploadFrom(event.clipboardData),
    handleDrop: (_view, event) => uploadFrom(event.dataTransfer),
  },
  onUpdate: () => { dirty = true; },
});

let dirty = false;
let raw = false;

const commands = {
  bold: (c) => c.toggleBold(),
  italic: (c) => c.toggleItalic(),
  strike: (c) => c.toggleStrike(),
  code: (c) => c.toggleCode(),
  h2: (c) => c.toggleHeading({ level: 2 }),
  h3: (c) => c.toggleHeading({ level: 3 }),
  bullet: (c) => c.toggleBulletList(),
  ordered: (c) => c.toggleOrderedList(),
  quote: (c) => c.toggleBlockquote(),
  codeblock: (c) => c.toggleCodeBlock(),
  hr: (c) => c.setHorizontalRule(),
  undo: (c) => c.undo(),
  redo: (c) => c.redo(),
};

toolbar.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-cmd]');
  if (!btn) return;
  e.preventDefault();
  const cmd = btn.dataset.cmd;
  if (cmd === 'raw') return toggleRaw(btn);
  if (raw) return;
  if (cmd === 'link') return setLink();
  if (cmd === 'image') return pickImage();
  commands[cmd](editor.chain().focus()).run();
});

editor.on('transaction', () => {
  for (const btn of toolbar.querySelectorAll('button[data-active]')) {
    const [name, attr] = btn.dataset.active.split(':');
    btn.classList.toggle('on', editor.isActive(name, attr ? { level: Number(attr) } : undefined));
  }
});

function toggleRaw(btn) {
  raw = !raw;
  if (raw) {
    source.value = editor.getMarkdown();
  } else {
    editor.commands.setContent(source.value, { contentType: 'markdown' });
  }
  source.hidden = !raw;
  mount.hidden = raw;
  btn.classList.toggle('on', raw);
}

function setLink() {
  const prev = editor.getAttributes('link').href || '';
  const href = window.prompt('Link URL (empty to remove)', prev);
  if (href === null) return;
  const chain = editor.chain().focus().extendMarkRange('link');
  if (href === '') chain.unsetLink().run();
  else if (/^(https?:|mailto:|\/)/i.test(href)) chain.setLink({ href }).run();
  else window.alert('Only http(s), mailto and site-relative links are allowed.');
}

function pickImage() {
  const input = document.createElement('input');
  input.type = 'file';
  input.accept = 'image/jpeg,image/png,image/gif,image/webp';
  input.multiple = true;
  input.onchange = () => uploadFiles([...input.files]);
  input.click();
}

function uploadFrom(dt) {
  const files = dt ? [...dt.files].filter((f) => f.type.startsWith('image/')) : [];
  if (!files.length) return false;
  uploadFiles(files);
  return true;
}

async function uploadFiles(files) {
  for (const file of files) {
    setStatus(`Uploading ${file.name}...`);
    const body = new FormData();
    body.append('image', file);
    body.append('post', form.dataset.post || '');
    try {
      const res = await fetch('/admin/images', { method: 'POST', body, headers: { 'X-CSRF': csrf }, credentials: 'same-origin' });
      const out = await res.json();
      if (!res.ok) throw new Error(out.error || res.statusText);
      const alt = window.prompt('Describe the image (alt text)', '') || '';
      // Insert with a paragraph after it, so typing continues below the image
      // instead of replacing the (selected) image node.
      editor.chain().focus().insertContent([{ type: 'image', attrs: { src: out.src, alt } }, { type: 'paragraph' }]).run();
      setStatus(`Added ${file.name} (${out.width}x${out.height})`);
    } catch (err) {
      setStatus(`Upload failed: ${err.message}`, true);
    }
  }
}

function setStatus(text, bad) {
  status.textContent = text;
  status.classList.toggle('bad', !!bad);
}

form.addEventListener('submit', () => {
  if (!raw) source.value = editor.getMarkdown();
  dirty = false;
});

document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 's') {
    e.preventDefault();
    form.requestSubmit(form.querySelector('button[name="action"][value="save"]'));
  }
});

for (const el of form.querySelectorAll('input, textarea')) el.addEventListener('input', () => { dirty = true; });
window.addEventListener('beforeunload', (e) => { if (dirty) e.preventDefault(); });
