// The public site ships no JavaScript (D-8). Every page is written to a file at build time, and
// with the client off SvelteKit puts no script in any of them. scripts/strip-scripts.js then
// removes the client bundle that Vite builds regardless, and scripts/check-static.js fails the
// build if a script or a reference to one is left.
export const prerender = true;
export const csr = false;
export const trailingSlash = 'never';
