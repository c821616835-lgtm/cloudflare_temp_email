import { createRouter, createWebHistory } from 'vue-router'
import Index from '../views/Index.vue'
import User from '../views/User.vue'
import UserOauth2Callback from '../views/user/UserOauth2Callback.vue'
import i18n from '../i18n'
import { api } from '../api'

const router = createRouter({
    history: createWebHistory(),
    routes: [
        {
            path: '/',
            alias: "/:lang/",
            component: Index
        },
        {
            path: '/user',
            alias: "/:lang/user",
            component: User
        },
        {
            path: '/user/oauth2/callback',
            alias: "/:lang/user/oauth2/callback",
            component: UserOauth2Callback
        },
        {
            path: '/admin',
            alias: "/:lang/admin",
            component: () => import('../views/Admin.vue')
        },
        {
            path: '/telegram_mail',
            alias: "/:lang/telegram_mail",
            component: () => import('../views/telegram/Mail.vue')
        },
        {
            name: 'not-found',
            path: '/:pathMatch(.*)*',
            redirect: '/'
        }
    ]
});


const LOGIN_QUERY_PARAMS = ['jwt', 'login_code'];

// The redirect below is skipped by vue-router when it equals the current route, so clean the real URL too.
const scrubLoginParamsFromLocation = () => {
    const url = new URL(window.location.href);
    if (!LOGIN_QUERY_PARAMS.some((param) => url.searchParams.has(param))) return;
    LOGIN_QUERY_PARAMS.forEach((param) => url.searchParams.delete(param));
    window.history.replaceState(window.history.state, '', `${url.pathname}${url.search}${url.hash}`);
};

const redeemLoginCode = (loginCode) => {
    if (typeof loginCode !== 'string' || !loginCode) return;
    api.redeemAutoLoginCode(loginCode).catch((error) => console.error(error));
};

const initialLoginCode = new URL(window.location.href).searchParams.get('login_code');
scrubLoginParamsFromLocation();
redeemLoginCode(initialLoginCode);

router.beforeEach((to, from, next) => {
    if (to.params.lang && ['en', 'zh'].includes(to.params.lang)) {
        i18n.global.locale.value = to.params.lang
    } else {
        i18n.global.locale.value = 'zh'
    }
    // Credentials must not stay in the address bar, history or analytics/ads page URLs.
    if ('jwt' in to.query || 'login_code' in to.query) {
        const { jwt: _legacyJwt, login_code: loginCode, ...query } = to.query;
        scrubLoginParamsFromLocation();
        redeemLoginCode(loginCode);
        next({ path: to.path, query, hash: to.hash, replace: true });
        return;
    }
    next()
});

export default router
