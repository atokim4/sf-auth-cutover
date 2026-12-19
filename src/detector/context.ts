import { TOKEN_CONTEXT, WORD_CONTEXT, type Confidence } from './types.js';

/** another identity provider's token endpoint or SDK: their password grants are not Salesforce's */
const OTHER_IDP = /\/auth\/v1\/|supabase|gotrue|login\.microsoftonline\.com|ciamlogin\.com|b2clogin\.com|\bokta\b|auth0|keycloak|\/realms\/|cognito|accounts\.google|oauth2\.googleapis/i;
const WINDOW = 40;

/**
 * A grant_type literal counts as Salesforce only when Salesforce shows up near it. Within WINDOW lines:
 * the token URL or a salesforce.com host = high, the word Salesforce/SFDC = medium; the word only
 * somewhere else in the file = low. When another identity provider (Supabase/GoTrue, Entra, Okta, Auth0,
 * Keycloak, Cognito, Google) is closer to the line than any Salesforce hint, it is that provider's grant: low.
 * A literal like "token?grant_type=password" with no oauth2 path is GoTrue's shape: low.
 */
export function nearbyConfidence(codeLines: string[], line: number): Confidence {
  const own = codeLines[line - 1] ?? '';
  if (/(?:^|[^\w/])token\?grant_type=/.test(own) && !/oauth2\/token/.test(own)) return 'low';
  const dist = (re: RegExp) => {
    for (let d = 0; d <= WINDOW; d++) {
      if (re.test(codeLines[line - 1 - d] ?? '') || re.test(codeLines[line - 1 + d] ?? '')) return d;
    }
    return Infinity;
  };
  const sfToken = dist(TOKEN_CONTEXT);
  const sfWord = Math.min(sfToken, dist(WORD_CONTEXT));
  const other = dist(OTHER_IDP);
  if (sfWord === Infinity || other < sfWord) return 'low';
  return sfToken < Infinity ? 'high' : 'medium';
}

const RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };
export const lower = (a: Confidence, b: Confidence): Confidence => (RANK[a] <= RANK[b] ? a : b);

/** rules that fire on a bare grant_type literal and so need Salesforce nearby */
export const GRANT_LITERAL_RULE = /^SF-(?:JS|PY)-(?:PASSWORD-GRANT|CLIENT-CREDENTIALS|JWT-BEARER)$/;
