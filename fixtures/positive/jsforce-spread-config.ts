import * as jsforce from 'jsforce';
import { baseOptions } from './options';

export const conn = new jsforce.Connection({ ...baseOptions, version: '62.0' });
export const ready = conn.login('u', 'p'); // @expect username-password
