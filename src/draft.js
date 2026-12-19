// Keep the reason out of HTTP requests and OIDC redirects until confirmation.
if (location.pathname === '/launch') {
  const values = new URLSearchParams(location.hash.slice(1))
  history.replaceState(null, '', '/launch')
  const role = values.get('role')
  if (/^[A-Za-z0-9._-]{1,128}$/.test(role || '')) {
    sessionStorage.setItem('draft', JSON.stringify({
      role, minutes: values.get('minutes'), reason: values.get('reason'), at: Date.now()
    }))
    location.replace('/?role=' + encodeURIComponent(role))
  }
} else {
  const saved = sessionStorage.getItem('draft')
  if (saved) {
    sessionStorage.removeItem('draft')
    const draft = JSON.parse(saved)
    const form = document.querySelector('#request')
    const notice = document.querySelector('#draft')
    notice.hidden = false
    notice.textContent = 'This draft could not be applied. Check the role, duration and eligibility.'
    if (form && form.dataset.role === draft.role && Date.now() - draft.at < 300000 &&
        [...form.elements.minutes.options].some(o => o.value === draft.minutes) &&
        draft.reason?.trim() && new TextEncoder().encode(draft.reason).length <= 500) {
      form.elements.minutes.value = draft.minutes
      form.elements.reason.value = draft.reason
      notice.textContent = 'Review the prefilled role, duration and reason before verifying.'
    }
  }
}
