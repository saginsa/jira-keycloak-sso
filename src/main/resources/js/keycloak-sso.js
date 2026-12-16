/*
 * Keycloak SSO for Jira: adds the sign-in button to the Jira login form, the login gadget and the JSM portal login.
 * The server decides where to return after sign-in (same rules as the automatic redirect).
 */
(function () {
    'use strict';

    var KEY = 'io.github.saginsa.jira-keycloak-sso:button.config';
    var cfg;
    try {
        cfg = window.WRM && WRM.data && WRM.data.claim(KEY);
    } catch (e) {
        cfg = null;
    }
    if (!cfg || cfg.mode === 'OFF') {
        return;
    }

    function contextPath() {
        if (window.AJS && AJS.contextPath) {
            return AJS.contextPath();
        }
        var m = document.querySelector('meta[name="ajs-context-path"]');
        return m ? m.getAttribute('content') : '';
    }

    function loggedIn() {
        var m = document.querySelector('meta[name="ajs-remote-user"]');
        return !!(m && m.getAttribute('content'));
    }

    var portal = /\/servicedesk\/customer\//.test(location.pathname);
    if (portal && !cfg.portal) {
        return;
    }

    function signInUrl() {
        var ctx = contextPath();
        var page = location.pathname;
        if (ctx && page.indexOf(ctx) === 0) {
            page = page.substring(ctx.length);
        }
        return ctx + cfg.loginPath + '?page=' + encodeURIComponent(page + location.search);
    }

    function makeLink(className) {
        var a = document.createElement('a');
        a.className = className + ' kcsso-button';
        a.href = signInUrl();
        a.textContent = cfg.button;
        a.addEventListener('click', function () {
            a.href = signInUrl();
        });
        return a;
    }

    /*
     * Jira login form and login gadget: one more AUI button row at the end of the form, under "Log In"
     * (the same place and look as other SSO apps use). JSM portal form: a plain button next to its submit button.
     * Jira 10 has one form for all three, with a submit button as wide as the form: a button of the same width under it.
     */
    function addButton(form) {
        if (form.querySelector('.buttons-container')) {
            var row = document.createElement('div');
            row.className = 'buttons-container form-footer kcsso-box';
            var buttons = document.createElement('div');
            buttons.className = 'buttons';
            buttons.appendChild(makeLink('aui-button'));
            row.appendChild(buttons);
            form.appendChild(row);
            return;
        }
        if (form.querySelector('[data-testid="login-button"]')) {
            form.appendChild(makeLink('aui-button kcsso-wide'));
            return;
        }
        var submit = form.querySelector('button[type="submit"], input[type="submit"]');
        var link = makeLink('aui-button kcsso-portal');
        if (submit && submit.parentNode) {
            submit.parentNode.insertBefore(link, submit.nextSibling);
        } else {
            form.appendChild(link);
        }
    }

    /* The dashboard login gadget has a fixed height measured before the button was added: grow it. */
    function fitGadget(form) {
        var box = form.closest ? form.closest('.gadget-inline') : null;
        if (!box || box.scrollHeight <= box.clientHeight) {
            return;
        }
        box.style.height = box.scrollHeight + 'px';
        if (window.jQuery) {
            jQuery(window).trigger('resize');
        }
    }

    /* Forms with a password field that are login forms (not the WebSudo or a change-password form). */
    function findLoginForms() {
        var found = [];
        var inputs = document.querySelectorAll('input[type="password"]');
        for (var i = 0; i < inputs.length; i++) {
            var f = inputs[i].form || inputs[i].closest('form');
            if (!f || f.getAttribute('data-kcsso') || found.indexOf(f) >= 0) {
                continue;
            }
            var id = (f.id || '') + ' ' + (f.className || '') + ' ' + (f.getAttribute('action') || '');
            if (/websudo|password|changepassword|resetpassword/i.test(id) && !/login/i.test(id)) {
                continue;
            }
            if (f.querySelectorAll('input[type="password"]').length > 1) {
                continue;
            }
            found.push(f);
        }
        return found;
    }

    function decorate() {
        if (loggedIn() && !portal) {
            return;
        }
        var forms = findLoginForms();
        for (var i = 0; i < forms.length; i++) {
            forms[i].setAttribute('data-kcsso', '1');
            addButton(forms[i]);
            fitGadget(forms[i]);
        }
    }

    function start() {
        decorate();
        if (window.MutationObserver) {
            /* The JSM portal and the dashboard gadget render their forms later. */
            var pending = false;
            new MutationObserver(function () {
                if (!pending) {
                    pending = true;
                    setTimeout(function () {
                        pending = false;
                        decorate();
                    }, 100);
                }
            }).observe(document.body, {childList: true, subtree: true});
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
})();
