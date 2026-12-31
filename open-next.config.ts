import { defineCloudflareConfig } from '@opennextjs/cloudflare';

export default defineCloudflareConfig({
  // 无状态应用，无需额外配置 R2/KV 增量缓存
});
