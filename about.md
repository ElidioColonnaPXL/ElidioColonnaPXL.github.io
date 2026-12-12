---
layout: page
classes: [field-notebook]
title: "About me"
seo_title: "About · The Guarded Kernel"
permalink: /about/
command: "cat about.md"
subtitle: "The person behind the guarded kernel."
description: "About The Guarded Kernel, a personal blog about blue teaming, incident analysis, detection, and APT research, and the projects behind it."
---

<div class="about-intro">
  <img class="about-intro__avatar" src="/assets/images/about/avatar.webp" alt="Profile picture: a line drawing of a classical statue head" width="160" height="160">
  <div class="about-intro__text" markdown="1">
I'm Elidio Colonna, a junior security analyst based in Belgium, focused on incident analysis, detection engineering, and threat research.

The Guarded Kernel documents my work in these areas through investigations, lab projects, and technical articles.
  </div>
</div>

## Why this blog?

Writing helps me make sense of what I'm learning. The guarded kernel is a place to work through an investigation, explain a detection idea, or take a closer look at a threat group's techniques.

I want the articles to be practical and clear: what happened, what the evidence shows, and what a defender can learn from it.

## Research scope

- **Incident analysis:** following evidence and reconstructing an attack.
- **Detection engineering:** turning attacker behaviour into useful detection logic.
- **Threat research:** understanding APT techniques and their defensive implications.

## Projects

Everything on this blog comes out of these open-source projects on GitHub.

<ul class="project-grid">
{%- for p in site.data.projects %}
  <li class="project-card">
    <a class="project-card__link" href="{{ p.repo }}">
      <img class="project-card__logo" src="{{ p.logo }}" alt="{{ p.name }} logo" width="400" height="380" loading="lazy">
      <span class="project-card__body">
        <span class="project-card__tag">{{ p.tag }}</span>
        <span class="project-card__summary">{{ p.summary }}</span>
        <span class="project-card__cta">View {{ p.name }} on GitHub →</span>
      </span>
    </a>
  </li>
{%- endfor %}
</ul>

## Find me online

You can find all my projects and notes on [GitHub](https://github.com/ElidioColonnaPXL).
