// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  // A separate body-level component avoids changing React-owned sidebar nodes.
  // It reads no session, cookie, storage, credential or private schema data.
  if (!location.pathname.startsWith('/admin/')) return;
  let scheduled = false;
  const update = () => {
    scheduled = false;
    const visible = [...document.querySelectorAll('aside,nav,[role="navigation"]')].some(node => node.getClientRects().length > 0);
    let entry = document.getElementById('community-management-entry');
    if (visible && !entry) {
      entry = document.createElement('a'); entry.id = 'community-management-entry';
      entry.className = 'community-management-entry'; entry.textContent = 'Community management';
      entry.href = '/api/community/management'; entry.target = '_blank'; entry.rel = 'noopener noreferrer';
      entry.setAttribute('aria-label', 'Open Community mail management in a new tab');
      document.body.append(entry);
    } else if (entry) entry.hidden = !visible;
  };
  const observer = new MutationObserver(() => {
    if (!scheduled) { scheduled = true; setTimeout(update, 100); }
  });
  observer.observe(document.body, {childList: true, subtree: true});
  update();
  window.addEventListener('pagehide', () => observer.disconnect(), {once: true});
})();
