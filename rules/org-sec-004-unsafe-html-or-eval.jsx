export function Bio({ html, text }) {
  // ruleid: org-sec-004-unsafe-html-or-eval
  const raw = <section dangerouslySetInnerHTML={{ __html: html }} />;
  // ok: org-sec-004-unsafe-html-or-eval
  const safe = <section>{text}</section>;
  return [raw, safe];
}

// ruleid: org-sec-004-unsafe-html-or-eval
const result = eval(userExpression);
