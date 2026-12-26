import { authClient } from '../lib/auth'
import { createRouter, createWebHistory } from 'vue-router'

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    {
      path: '/',
      redirect: '/auth'
    },
    {
      path: '/dashboard',
      name: 'dashboard',
      component: () => import('../views/DashboardView.vue'),
      meta: { requiresAuth: true }
    },
    {
      path: '/test/:pathMatch(.*)*',
      name: 'test-path',
      component: () => import('../views/TestPathView.vue')
    },
    {
      path: '/admin/:pathMatch(.*)*',
      name: 'admin',
      component: () => import('../views/AdminView.vue')
    },
    {
      
      path: '/auth/:pathMatch(.*)*',
      name: 'auth',
      component: () => import('../views/AuthView.vue')
    }
  ],
})

router.beforeEach(async to => {
  if (to.matched.some(record => record.meta.requiresAuth) && !await authClient.getSession()) {
    return { name: 'auth', query: { redirect: to.fullPath } }
  }
})

export default router
