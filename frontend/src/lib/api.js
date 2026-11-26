// Accès au backend Go (liaisons Wails : window.go.gui.App.*) et aux
// événements (window.runtime.EventsOn). Hors Wails (vite dev), un backend
// factice minimal permet d'afficher l'interface.
const go = () => window.go?.gui?.App

export const api = new Proxy({}, {
  get: (_, name) => (...args) => {
    const b = go()
    if (!b || !b[name]) return Promise.reject(new Error('backend indisponible : ' + String(name)))
    return b[name](...args)
  },
})

export function on(event, cb) {
  if (window.runtime?.EventsOn) return window.runtime.EventsOn(event, cb)
  return () => {}
}
