import { writable, derived } from 'svelte/store'

// Les traductions viennent du backend Go (internal/i18n) : une seule source.
export const catalog = writable({})
export const lang = writable('fr')

export const t = derived(catalog, ($c) => (key, params = {}) => {
  let s = $c[key] ?? key
  for (const [k, v] of Object.entries(params)) s = s.replaceAll('{' + k + '}', String(v))
  return s
})

export function fmtBytes(n, l) {
  const fr = l === 'fr'
  const u = fr ? ['o', 'Kio', 'Mio', 'Gio', 'Tio'] : ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let i = 0
  n = Number(n || 0)
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++ }
  return (i ? n.toFixed(1) : n) + ' ' + u[i]
}

export function fmtRate(bitsPerSec) {
  const u = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s']
  let i = 0, n = bitsPerSec || 0
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++ }
  return n.toFixed(i ? 1 : 0) + ' ' + u[i]
}

export function fmtTime(iso) {
  if (!iso || iso.startsWith('0001')) return '—'
  const d = new Date(iso)
  return d.toLocaleTimeString()
}
