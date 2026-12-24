// Never persist signed Mini App data, log it or pass it to third-party scripts.
interface TelegramWebApp { initData: string; ready(): void; close(): void }
declare global { interface Window { Telegram?: { WebApp?: TelegramWebApp } } }
export function takeInitData() {
  const data=window.Telegram?.WebApp?.initData || new URLSearchParams(location.hash.slice(1)).get('tgWebAppData') || ''
  if (location.hash) history.replaceState(null, '', location.pathname + location.search)
  return data
}
export function telegramEvent(event: 'web_app_ready' | 'web_app_close') {
  if (window.Telegram?.WebApp) {
    if (event === 'web_app_ready') window.Telegram.WebApp.ready()
    else window.Telegram.WebApp.close()
    return true
  }
  const host = window as Window & {
    TelegramWebviewProxy?: { postEvent: (name: string, data: string) => void }
    external: External & { notify?: (message: string) => void }
  }
  const message = JSON.stringify({ eventType: event, eventData: {} })
  if (host.TelegramWebviewProxy?.postEvent) host.TelegramWebviewProxy.postEvent(event, '{}')
  else if (host.external?.notify) host.external.notify(message)
  else if (window.parent !== window) window.parent.postMessage(message, 'https://web.telegram.org')
  else return false
  return true
}
