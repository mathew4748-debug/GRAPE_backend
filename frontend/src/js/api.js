// ── API 엔드포인트 ─────────────────────────────────────────────────────────
// config.js(window.GRAPE_API_BASE)에서 보안 레이어 주소를 읽는다.
// 빈 문자열이면 같은 origin으로 요청한다 (로컬 개발).

const API_BASE = window.GRAPE_API_BASE || '';

// ── 토큰 / 사용자 유틸 ─────────────────────────────────────────────────────

function getToken() {
  return localStorage.getItem('token');
}

function getRefreshToken() {
  return localStorage.getItem('refresh_token');
}

function parseJwt(token) {
  try {
    const base64 = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(atob(base64));
  } catch {
    return null;
  }
}

function getCurrentUser() {
  const token = getToken();
  if (!token) return null;
  return parseJwt(token);
}

function logout() {
  const refreshToken = getRefreshToken();
  if (refreshToken) {
    // 서버에서 refresh token 무효화 (fire & forget)
    fetch(`${API_BASE}/auth/logout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    }).catch(() => {});
  }
  localStorage.removeItem('token');
  localStorage.removeItem('refresh_token');
  location.href = '/pages/auth/login.html';
}

// ── Access token 갱신 ─────────────────────────────────────────────────────

async function tryRefresh() {
  const refreshToken = getRefreshToken();
  if (!refreshToken) return false;
  try {
    const res = await fetch(`${API_BASE}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
    if (!res.ok) return false;
    const data = await res.json();
    localStorage.setItem('token', data.access_token);
    return true;
  } catch {
    return false;
  }
}

// ── fetch 래퍼 ─────────────────────────────────────────────────────────────

async function apiFetch(path, options = {}) {
  const makeHeaders = () => {
    const token = getToken();
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (token) headers['Authorization'] = `Bearer ${token}`;
    return headers;
  };

  const url = `${API_BASE}${path}`;
  let res = await fetch(url, { ...options, headers: makeHeaders() });

  // 401 → access token 갱신 후 1회 재시도
  if (res.status === 401) {
    const refreshed = await tryRefresh();
    if (refreshed) {
      res = await fetch(url, { ...options, headers: makeHeaders() });
    } else {
      // 갱신 실패 → 자동 로그아웃
      alert('세션이 만료되었습니다. 다시 로그인해주세요.');
      logout();
      throw new Error('세션이 만료되었습니다.');
    }
  }

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try { detail = (await res.json()).detail || detail; } catch {}
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }

  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

// ── 날짜 포맷 ──────────────────────────────────────────────────────────────

function formatDate(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  return `${d.getFullYear()}.${String(d.getMonth() + 1).padStart(2, '0')}.${String(d.getDate()).padStart(2, '0')}`;
}

function formatDateTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  return `${formatDate(iso)} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

// ── 네비게이션 렌더링 ──────────────────────────────────────────────────────

function renderNav(containerId) {
  const user = getCurrentUser();
  const el = document.getElementById(containerId);
  if (!el) return;

  el.innerHTML = `
    <nav class="nav">
      <div class="nav-inner">
        <a href="/pages/board/list.html" class="nav-logo">GRAPE</a>
        <div class="nav-search">
          <input type="text" id="nav-q" placeholder="검색어 입력..." />
          <button onclick="navSearch()">검색</button>
        </div>
        <div class="nav-actions">
          ${user ? `
            ${user.role === 'admin' ? `<a href="/pages/admin/index.html" class="btn btn-outline">관리자</a>` : ''}
            <a href="/pages/mypage/index.html" class="btn btn-outline">마이페이지</a>
            <button class="btn btn-outline" onclick="logout()">로그아웃</button>
          ` : `
            <a href="/pages/auth/login.html" class="btn btn-outline">로그인</a>
            <a href="/pages/auth/register.html" class="btn btn-primary">회원가입</a>
          `}
        </div>
      </div>
    </nav>
  `;

  document.getElementById('nav-q')?.addEventListener('keydown', e => {
    if (e.key === 'Enter') navSearch();
  });
}

function navSearch() {
  const q = document.getElementById('nav-q')?.value.trim();
  if (q) location.href = `/pages/board/search.html?q=${encodeURIComponent(q)}`;
}

// ── 클라이언트 사이드 리다이렉트 로그 ─────────────────────────────────────

function logClientRedirect(errorType) {
  const token = getToken();
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  fetch(`${API_BASE}/auth/client-log`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ path: location.pathname + location.search, error_type: errorType }),
  }).catch(() => {});
}

// ── 심각도 뱃지 ────────────────────────────────────────────────────────────

function severityBadge(severity) {
  const map = {
    critical: 'badge-red',
    high:     'badge-orange',
    medium:   'badge-yellow',
    low:      'badge-blue',
  };
  return `<span class="badge ${map[severity] || 'badge-gray'}">${severity}</span>`;
}
