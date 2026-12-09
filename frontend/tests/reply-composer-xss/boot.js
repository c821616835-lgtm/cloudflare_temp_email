import { createApp } from 'vue';
import i18n from '../../src/i18n';
import Harness from './Harness.vue';

i18n.global.locale.value = 'en';

createApp(Harness).use(i18n).mount('#app');
