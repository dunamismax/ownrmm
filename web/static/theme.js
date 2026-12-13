// Applies the operator's stored theme before the first paint (src/lib/design/theme.ts says how
// the choice is made and kept). A classic script loaded from <head>: the Content-Security-Policy
// allows no inline one, and a module would run after the page is drawn.
try {
	const choice = localStorage.getItem('ownrmm.theme');
	if (choice === 'light' || choice === 'dark') {
		document.documentElement.setAttribute('data-theme', choice);
	}
} catch {
	// Storage is refused: the page follows the system's colour scheme.
}
