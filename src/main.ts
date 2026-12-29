/// <reference types="vite-plugin-pwa/client" />

import { createApp } from 'vue';
import App from '@/App.vue';
import router from '@/router';
import { offerReload } from '@/utils/module-load';

import '@/assets/main.scss';
import 'vue-virtual-scroller/dist/vue-virtual-scroller.css';
import 'vue3-toastify/dist/index.css';

window.addEventListener('vite:preloadError', offerReload);

// https://vite-pwa-org.netlify.app/guide/auto-update
import { registerSW } from 'virtual:pwa-register';
registerSW({ immediate: true });

// Initialize browser services
import { IDBStatsDb } from '@/services/database/stats_browser';
import { IDBProjDb } from './services/database/proj_db_browser';
import { IDBBootStateDb } from './services/database/boot_db_browser';
import streamSaver from 'streamsaver';

import Bugsnag from '@bugsnag/js'
import BugsnagPluginVue from '@bugsnag/plugin-vue'
import BugsnagPerformance from '@bugsnag/browser-performance'

globalThis._o = {
  stats: new IDBStatsDb(),
  ProjDb: IDBProjDb,
  bootState: new IDBBootStateDb(),

  getStorageRoot: () => window.navigator.storage.getDirectory(),
  streamSaver: streamSaver,
};

Bugsnag.start({
  apiKey: 'a41b01b8de77ceea576510367b8be8c5',
  plugins: [new BugsnagPluginVue()]
})
BugsnagPerformance.start({ apiKey: 'a41b01b8de77ceea576510367b8be8c5' })

const bugsnagVue = Bugsnag.getPlugin('vue')

// Initialize Vue app
const app = createApp(App);
app.use(bugsnagVue!)
app.use(router);
app.mount('#app');
