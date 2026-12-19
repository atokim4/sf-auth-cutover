export { TokenCache, type SalesforceToken, type TokenFetcher, type TokenCacheOptions } from './token-cache.js';
export { clientCredentials, jwtBearer, signJwtAssertion, type ClientCredentialsConfig, type JwtBearerConfig } from './flows.js';
export { createSfFetch } from './sf-fetch.js';
export { connectJsforce, jsforceRefreshFn } from './jsforce.js';
export { SalesforceAuthError } from './errors.js';
