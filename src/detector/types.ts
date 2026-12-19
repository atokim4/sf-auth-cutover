export type Flow =
  | 'oauth-password' // grant_type=password, retires 2027-02-20
  | 'soap-login' // SOAP API login(), retires Summer '27
  | 'username-password' // one of the two above; which one depends on config we cannot see
  | 'client-credentials'
  | 'jwt-bearer'
  | 'config-hint'; // a Salesforce password / security token in config

export type Confidence = 'high' | 'medium' | 'low';

export interface Finding {
  rule: string;
  flow: Flow;
  file: string;
  line: number;
  column: number;
  confidence: Confidence;
  message: string;
  snippet: string;
  library?: string | null;
  /** machine-readable rewrite info from the python helper */
  fix?: PyFix;
}

export type PyFix =
  | { kind: 'py-call'; span: [number, number, number, number]; func: string; keep: string[] }
  | { kind: 'py-grant'; span: [number, number, number, number]; drop_lines: number[]; dict_lines: [number, number] };

export const RETIRING: ReadonlySet<Flow> = new Set(['oauth-password', 'soap-login', 'username-password']);
export const READY: ReadonlySet<Flow> = new Set(['client-credentials', 'jwt-bearer']);

export function deadline(flow: Flow): string | null {
  switch (flow) {
    case 'oauth-password':
    case 'username-password':
      return '2027-02-20';
    case 'soap-login':
      return "Summer '27";
    default:
      return null;
  }
}

/** Salesforce context in code (strings/identifiers, not comments) */
export const TOKEN_CONTEXT = /services\/oauth2\/token|(?:^|[./])salesforce\.com|force\.com/i;
export const WORD_CONTEXT = /salesforce|sfdc/i;
export const JWT_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
export const SOAP_NS = /urn:(?:partner|enterprise)\.soap\.sforce\.com/i;
export const SOAP_LOGIN = /<\s*(?:\w+:)?login[\s>]/i;
