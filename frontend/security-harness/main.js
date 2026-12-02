import { createApp, h } from 'vue'
import { createI18n } from 'vue-i18n'
import { NMessageProvider } from 'naive-ui'
import AdminSendBox from '../src/views/admin/SendBox.vue'
import UserSendBox from './UserSendBox.vue'

const i18n = createI18n({
  legacy: false,
  locale: 'en',
  messages: { en: {}, zh: {} },
})

const view = new URLSearchParams(location.search).get('view')
const Root = view === 'user' ? UserSendBox : AdminSendBox

const app = createApp({
  render() {
    return h(NMessageProvider, null, {
      default: () => h(Root),
    })
  },
})
app.use(i18n)
app.mount('#app')
