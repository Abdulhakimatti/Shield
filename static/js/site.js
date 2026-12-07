(function () {
  var themeToggle = document.getElementById('themeToggle');
  if (themeToggle) {
    var savedTheme = localStorage.getItem('dg-theme');
    if (savedTheme === 'light') document.body.classList.add('light-mode');
    themeToggle.setAttribute('aria-label', document.body.classList.contains('light-mode') ? 'تفعيل الوضع الداكن' : 'تفعيل الوضع الفاتح');
    themeToggle.querySelector('span').textContent = document.body.classList.contains('light-mode') ? '☾' : '☼';
    themeToggle.addEventListener('click', function () {
      var lightMode = document.body.classList.toggle('light-mode');
      localStorage.setItem('dg-theme', lightMode ? 'light' : 'dark');
      themeToggle.setAttribute('aria-label', lightMode ? 'تفعيل الوضع الداكن' : 'تفعيل الوضع الفاتح');
      themeToggle.querySelector('span').textContent = lightMode ? '☾' : '☼';
    });
  }

  var search = document.getElementById('guideSearch');
  if (search) {
    var cards = Array.prototype.slice.call(document.querySelectorAll('.guide-item'));
    var count = document.getElementById('guideCount');
    var empty = document.getElementById('noGuides');
    search.addEventListener('input', function () {
      var query = search.value.trim().toLocaleLowerCase('ar');
      var visible = 0;
      cards.forEach(function (card) {
        var matches = card.dataset.search.toLocaleLowerCase('ar').indexOf(query) !== -1;
        card.classList.toggle('d-none', !matches);
        visible += matches ? 1 : 0;
      });
      document.querySelectorAll('.guide-category').forEach(function (group) {
        group.classList.toggle('d-none', !group.querySelector('.guide-item:not(.d-none)'));
      });
      count.textContent = visible + ' موضوع';
      empty.classList.toggle('d-none', visible !== 0);
    });
  }

  document.querySelectorAll('.reveal-password').forEach(function (button) {
    button.addEventListener('click', function () {
      var input = document.getElementById('password');
      var reveal = input.type === 'password';
      input.type = reveal ? 'text' : 'password';
      button.setAttribute('aria-label', reveal ? 'إخفاء كلمة المرور' : 'إظهار كلمة المرور');
      button.setAttribute('aria-pressed', reveal ? 'true' : 'false');
    });
  });
})();
