// The recovery key step (ui::recovery_key): make the key, show it once,
// copy or download it, and post only its did:key. The private key is never
// in a form field, so nothing on this page can send it.
(function () {
  var f = document.getElementById('rk')
  if (!f || !window.crypto || !crypto.getRandomValues || typeof BigInt !== 'function') return
  var $ = function (id) {
    return document.getElementById(id)
  }
  var made = null
  var make = $('rk-make'),
    box = $('rk-made'),
    saved = $('rk-saved'),
    addBtn = $('rk-add')
  make.hidden = false
  make.addEventListener('click', function () {
    made = RK.generate()
    $('rk-priv').textContent = made.privateMultikey
    $('rk-pub').textContent = made.didKey
    f.elements.did_key.value = made.didKey
    saved.checked = false
    addBtn.disabled = true
    box.hidden = false
    addBtn.hidden = false
    make.textContent = 'Make a different key'
  })
  saved.addEventListener('change', function () {
    addBtn.disabled = !(made && saved.checked)
  })
  $('rk-copy').addEventListener('click', function () {
    if (!made) return
    var done = function (ok) {
      $('rk-copied').textContent = ok ? 'Copied.' : 'Copying failed: select the key and copy it yourself.'
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(made.privateMultikey).then(
        function () {
          done(true)
        },
        function () {
          done(false)
        }
      )
    } else done(false)
  })
  $('rk-dl').addEventListener('click', function () {
    if (!made) return
    var d = f.dataset
    var text =
      'PLC recovery (rotation) key for @' + d.handle + '\n\n' +
      'KEEP THIS FILE SECRET. Anyone who has the private key can take over your identity.\n\n' +
      'This key was made in your browser and never sent to ' + d.server + ' or anywhere else.\n' +
      'It is first in your DID\'s rotation keys, so it can recover your account if ' + d.server + '\n' +
      'ever fails or acts against you, with a PLC tool such as goat or PDS MOOver\'s restore.\n' +
      'If you lose it, you lose this recovery option. If someone else gets it, they could take control of your identity.\n' +
      'What a rotation key is: https://atproto.com/guides/account-recovery#rotation-keys\n\n' +
      'DID: ' + d.did + '\n' +
      'Handle: @' + d.handle + '\n' +
      'Public key: ' + made.didKey + '\n' +
      'Private key (multikey): ' + made.privateMultikey + '\n' +
      'Private key (secp256k1, hex): ' + made.privateHex + '\n'
    var url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    var a = document.createElement('a')
    a.href = url
    a.download = d.handle + '-recovery-key.txt'
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(function () {
      URL.revokeObjectURL(url)
    }, 1000)
  })
  f.addEventListener('submit', function (e) {
    var add = e.submitter && e.submitter.value === 'add'
    if (add && !(made && saved.checked)) e.preventDefault()
    if (!add) f.elements.did_key.value = ''
  })
})();
