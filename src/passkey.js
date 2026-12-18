const form = document.querySelector('form')
const button = form.querySelector('button')
button.addEventListener('click', async () => {
  button.disabled = true
  try {
    const {publicKey} = JSON.parse(form.dataset.options)
    const credential = form.dataset.register === 'true'
      ? await navigator.credentials.create({
          publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey)
        })
      : await navigator.credentials.get({
          publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey)
        })
    form.elements.response.value = JSON.stringify(credential.toJSON())
    form.submit()
  } catch (error) {
    form.querySelector('[role=status]').textContent =
      'Passkey operation failed (' + error.name + '). Retry or cancel and start again.'
    button.disabled = false
  }
})
