import assert from 'node:assert/strict'
import test from 'node:test'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ExplainabilityView from './ExplainabilityView.tsx'
import MitigationPanel from './MitigationPanel.tsx'
import MlResearchPanel from './MlResearchPanel.tsx'

;(globalThis as unknown as { React: typeof React }).React = React

test('ExplainabilityView renders suspicious and benign token weights, normalization diff, and rule-tag disclosure', () => {
  const html = renderToStaticMarkup(
    createElement(ExplainabilityView, {
      explanation: {
        method: 'linear-tfidf-ngram',
        note: 'coef * tf-idf',
        attack_type_method: 'post-detection-rule-tagging',
        normalized_query: '1 union select password from users ;',
        normalization_changed: true,
        obfuscation_flags: ['sql_comment'],
        matched_rules: ['Comment Syntax'],
        contributions: [
          { token: 'union', weight: 2.31, direction: 'suspicious' },
          { token: 'from', weight: -0.81, direction: 'benign' },
        ],
      },
    }),
  )

  assert.ok(html.includes('Token attribution'))
  assert.ok(html.includes('Linear TF-IDF n-grams'))
  assert.ok(html.includes('1 union select password from users ;'))
  assert.ok(html.includes('sql comment'))
  assert.ok(html.includes('+2.31'))
  assert.ok(html.includes('-0.81'))
  assert.ok(html.includes('post-detection regex rule tagging'))
})

test('ExplainabilityView handles loading and null states cleanly', () => {
  const loadingHtml = renderToStaticMarkup(createElement(ExplainabilityView, { explanation: null, loading: true }))
  assert.ok(loadingHtml.includes('Computing token contributions'))

  const emptyHtml = renderToStaticMarkup(createElement(ExplainabilityView, { explanation: null }))
  assert.equal(emptyHtml, '')
})

test('MitigationPanel highlights parameterized queries and respects read-only mode', () => {
  const readOnlyHtml = renderToStaticMarkup(createElement(MitigationPanel, { readOnly: true }))
  assert.ok(readOnlyHtml.includes('parameterized queries'))
  assert.ok(!readOnlyHtml.includes('Block IP'))
  assert.ok(!readOnlyHtml.includes('Export WAF'))

  const adminHtml = renderToStaticMarkup(createElement(MitigationPanel, { readOnly: false }))
  assert.ok(adminHtml.includes('Block IP'))
  assert.ok(adminHtml.includes('Export WAF / Nginx rules'))
})

test('MlResearchPanel renders all four research tabs cleanly', () => {
  const html = renderToStaticMarkup(createElement(MlResearchPanel, { readOnly: false }))
  assert.ok(html.includes('Baseline &amp; Curves'))
  assert.ok(html.includes('Threshold Tuning'))
  assert.ok(html.includes('Obfuscation Ablation'))
  assert.ok(html.includes('End-to-End Lab'))
  assert.ok(html.includes('Re-run benchmark'))
})
