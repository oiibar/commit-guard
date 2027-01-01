import { defineConfig } from 'wxt';

export default defineConfig({
  modules: ['@wxt-dev/module-react'],

  manifest: {
    name: 'Commit Guard',
    description: 'Intelligent Git commit security analysis',
    permissions: ['activeTab', 'storage', 'clipboardWrite'],
    host_permissions: ['http://127.0.0.1:8000/*'],
  },
});
