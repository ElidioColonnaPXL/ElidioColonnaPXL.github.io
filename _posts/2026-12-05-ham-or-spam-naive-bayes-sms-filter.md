---
layout: post
title: "Ham or Spam: Building a Naive Bayes SMS Filter"
description: "Build an SMS spam filter with Naive Bayes, follow one message through the math, and see why 97.6% accuracy still lets one in nine spam texts through."
card_description: "A Naive Bayes filter scored 97.6% accuracy on held-out texts. A model that never flags anything already scores 87.3%."
date: 2026-12-05 00:00:00 +0100
category: "Detection engineering"
ships: [Jupyter notebook]
tags: [Machine Learning, Naive Bayes, NLP, Spam Detection, Phishing]
permalink: /articles/ham-or-spam-naive-bayes-sms-filter/
thumbnail: /assets/images/ham-or-spam/ham-or-spam-emblem-cover.webp
thumbnail_alt: 'A row of green message bubbles moving along a line, with one amber bubble marked $ ! diverted downward'
---

## How it works

My spam filter labelled **97.6%** of 1,034 unseen text messages correctly. That sounds excellent until you compare it with a filter that does nothing: because only about 1 in 8 messages is spam, answering "not spam" every time already scores **87.3%**. The number that matters is how much spam gets caught, and here the filter caught **117 of 131** spam texts. Fourteen got through, and eleven normal messages were wrongly flagged.

The model learns from labelled examples. It counts which words show up in spam ("claim", "prize", "free") and which show up in normal messages ("later", "lol", "sure"). For a new message, it weighs those word counts against how common spam is overall and outputs a probability. That's the same idea behind the first generation of email spam filters, and it still makes a fast, explainable baseline. I built it as part of the Hack The Box Academy module *Applications of AI in InfoSec*.

<figure class="article-figure">
  <a href="{{ '/assets/images/ham-or-spam/01-result-at-a-glance.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the accuracy, baseline and spam recall chart at full size">
    <img src="{{ '/assets/images/ham-or-spam/01-result-at-a-glance.png' | relative_url }}" alt="Model accuracy was 97.6%, an always-ham baseline scored 87.3%, and spam recall was 89.3%." width="1425" height="495" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 1 — Accuracy counts every correct label. Recall counts how much of the actual spam the filter caught. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## The dataset

The SMS Spam Collection holds **5,572** English text messages labelled `ham` (legitimate) or `spam`. It was assembled in 2011 from the Grumbletext complaint forum, the NUS SMS Corpus and other sources. I dropped **403 exact duplicates**, leaving **5,169** messages: 4,516 ham and 653 spam. [UCI SMS Spam Collection][uci] · [Almeida et al., DocEng 2011][paper]

<figure class="article-figure">
  <a href="{{ '/assets/images/ham-or-spam/02-class-balance.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the class balance chart at full size">
    <img src="{{ '/assets/images/ham-or-spam/02-class-balance.png' | relative_url }}" alt="4,516 ham messages (87.4%) and 653 spam messages (12.6%)." width="1200" height="480" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 2 — Class balance after removing duplicates. The imbalance is why accuracy alone is misleading. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

Spam looks different on the surface. The median spam message is **148 characters** against **53** for ham, so it fills most of the 160-character SMS limit. Ninety-four percent of spam contains a digit, usually a short code or premium-rate number, and a third mentions `$` or `£`. That's why the preprocessing keeps `$` and `!` instead of stripping all punctuation. As the next section shows, that choice never reached the model.

<figure class="article-figure">
  <a href="{{ '/assets/images/ham-or-spam/03-spam-signals.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the spam signal rates chart at full size">
    <img src="{{ '/assets/images/ham-or-spam/03-spam-signals.png' | relative_url }}" alt="Digits appear in 94% of spam vs 16% of ham; exclamation marks 47% vs 12%; currency 33% vs 0%; URLs 14% vs 0%; over 120 characters 81% vs 16%." width="1425" height="630" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 3 — Share of each class that contains a simple surface signal. Measured on the raw text before preprocessing. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## The technique

### Naive Bayes in short

Bayes' theorem turns "how often does this word appear in spam?" into "how likely is this message spam, given its words?":

```text
P(spam | words) = P(words | spam) × P(spam) / P(words)
```

`P(spam)` is the prior, the base rate of spam (0.126 here). `P(words | spam)` is the likelihood, learned from the training messages. The *naive* part is the assumption that words are independent given the class, so the likelihood becomes a product of per-word probabilities. That's false for language ("free" and "prize" travel together), but it makes training a matter of counting and still ranks messages well.

Take a message containing **free** and **call**, using document frequencies from this dataset:

| | Prior | P(free \| class) | P(call \| class) | Product |
| --- | ---: | ---: | ---: | ---: |
| Spam | 0.126 | 0.227 | 0.435 | 0.01244 |
| Ham | 0.874 | 0.012 | 0.039 | 0.00041 |

Dividing by the sum of both products gives **P(spam) ≈ 0.97**. Two words are enough to overturn a 7-to-1 prior in favour of ham. The same table also shows the risk: "free" appears in 1.2% of ham ("are you free now?"), which comes back in the results.

`MultinomialNB` works on word counts and in log space, so multiplying becomes adding. Each word contributes a log-odds score, positive toward spam and negative toward ham. [scikit-learn Naive Bayes][mnb]

### Clean the text

Every message goes through the same function at training and at prediction time:

```python
def preprocess_message(message):
    message = message.lower()
    message = re.sub(r"[^a-z\s$!]", "", message)  # keep $ and !
    tokens = word_tokenize(message)
    tokens = [w for w in tokens if w not in stop_words]
    tokens = [stemmer.stem(w) for w in tokens]      # Porter stemmer
    return " ".join(tokens)
```

Lowercasing merges `FREE` and `free`. Removing digits drops phone numbers and short codes, which are too varied to learn one by one. Stop-word removal and stemming shrink the vocabulary, so `entry` and `entries` both become `entri`. Here is one real spam message before and after:

```text
before: Free entry in 2 a wkly comp to win FA Cup final tkts 21st May 2005.
        Text FA to 87121 to receive entry question(std txt rate)...
after:  free entri wkli comp win fa cup final tkt st may text fa
        receiv entri questionstd txt ratetc appli over
```

The output is not pretty, but it's consistent, and consistency is what the counts need. Text-speak like `wkli` and `tkt` survives as its own token.

### Count the words

`CountVectorizer` builds a bag-of-words matrix: one row per message, one column per term, each cell a count. With `ngram_range=(1, 2)` it adds bigrams, so `urgent free` becomes a feature alongside `urgent` and `free`. `max_df=0.9` drops any term found in more than 90% of messages. The result is a sparse **5,169 × 37,069** matrix. [scikit-learn CountVectorizer][cv]

```python
vectorizer = CountVectorizer(min_df=1, max_df=0.9, ngram_range=(1, 2))
```

### Train and tune

A `Pipeline` chains the vectorizer and the classifier so both are fitted on the same data and saved as one object. `GridSearchCV` then tests smoothing values with 5-fold cross-validation, scoring on F1 because the classes are imbalanced.

```python
pipeline = Pipeline([
    ("vectorizer", vectorizer),
    ("classifier", MultinomialNB()),
])
grid_search = GridSearchCV(
    pipeline,
    {"classifier__alpha": [0.01, 0.1, 0.15, 0.2, 0.25, 0.5, 0.75, 1.0]},
    cv=5,
    scoring="f1",
)
grid_search.fit(df["message"], y)
best_model = grid_search.best_estimator_
```

`alpha` is additive smoothing. It adds a pseudo-count to every term so a word never seen in spam doesn't get a probability of zero and veto the whole message. Higher `alpha` pulls rare-word probabilities toward each other, which makes the model more cautious: precision rises and recall falls. The best F1 was **0.928** at `alpha = 0.25`.

<figure class="article-figure">
  <a href="{{ '/assets/images/ham-or-spam/04-alpha-tuning.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the alpha tuning chart at full size">
    <img src="{{ '/assets/images/ham-or-spam/04-alpha-tuning.png' | relative_url }}" alt="As alpha grows from 0.01 to 2, precision rises from 0.935 to 0.983, recall falls from 0.902 to 0.861, and F1 peaks at 0.928 at alpha 0.25." width="1350" height="630" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 4 — Mean 5-fold cross-validation scores per smoothing value. I extended the grid to 2.0 to show the trend past the lesson's range. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

### Follow one message

I scored a test message the model had never seen:

```text
URGENT! You won a FREE $500 gift card! Click www.claim-prize.xyz NOW!
urgent ! free $ gift card ! click wwwclaimprizexyz !
```

Only six of its terms exist in the vocabulary. The URL collapses into one unknown token. The `$` and `!` that preprocessing kept are dropped as well: `CountVectorizer`'s default `token_pattern` only matches runs of two or more word characters. I confirmed it on a toy string, where `free $ prize ! now` produced only `free`, `prize`, `now` and their bigrams. Passing a custom pattern such as `token_pattern=r"(?u)\b\w\w+\b|[$!]"` would let those symbols count. The prior starts the message at **−1.93** log-odds (1 in 8). `urgent` alone adds **+4.29**, the bigram `urgent free` adds **+2.64**, and `free`, `click` and `gift` add the rest. The total lands near +10.8 log-odds, or **P(spam) = 0.99998**.

<figure class="article-figure">
  <a href="{{ '/assets/images/ham-or-spam/05-token-contributions.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the token contribution chart at full size">
    <img src="{{ '/assets/images/ham-or-spam/05-token-contributions.png' | relative_url }}" alt="The prior contributes -1.93; urgent +4.29, urgent free +2.64, free +2.27, click +1.88, gift +1.71, card -0.10." width="1350" height="450" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 5 — Each bar is that term's log-odds contribution (log P(term | spam) − log P(term | ham)). The grey bar is the class prior. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

This is the main operational strength of Naive Bayes: every verdict breaks down into per-token weights an analyst can read.

## The results

To measure the model honestly, I held out a stratified **20%** (1,034 messages) and trained on the rest with the same pipeline and `alpha`. Of 903 ham messages, **892** were kept; of 131 spam messages, **117** were caught.

| Class | Precision | Recall | F1 | Support |
| --- | ---: | ---: | ---: | ---: |
| Ham | 0.985 | 0.988 | 0.986 | 903 |
| Spam | 0.914 | 0.893 | 0.903 | 131 |

<figure class="article-figure">
  <a href="{{ '/assets/images/ham-or-spam/06-confusion-matrix.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the confusion matrix at full size">
    <img src="{{ '/assets/images/ham-or-spam/06-confusion-matrix.png' | relative_url }}" alt="Ham: 892 predicted ham, 11 predicted spam. Spam: 14 predicted ham, 117 predicted spam." width="960" height="750" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 6 — Read across each actual row. Each cell shows the share of its row and the message count. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

The ranking quality is high (ROC AUC **0.974**, average precision **0.947**), but the probabilities are not well calibrated. **89%** of test messages scored below 0.01 or above 0.99. The independence assumption counts correlated words as separate evidence, so the model is overconfident. Treat the score as a ranking, not as a real-world probability.

<figure class="article-figure">
  <a href="{{ '/assets/images/ham-or-spam/07-roc-pr-scores.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the ROC, precision-recall and score distribution charts at full size">
    <img src="{{ '/assets/images/ham-or-spam/07-roc-pr-scores.png' | relative_url }}" alt="ROC curve with AUC 0.974, precision-recall curve with AP 0.947, and a histogram of predicted spam probabilities concentrated at 0 and 1." width="2250" height="645" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 7 — ROC and precision-recall curves on the holdout set, and the distribution of predicted spam probabilities (log scale). The dashed line is the 0.5 threshold. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

The mistakes follow a clear pattern:

- **False positives are "free" and "call" in a normal sense.** "Sir, i am waiting for your call, once free please call me" scored 0.998. "Are you free now? can i call now?" scored 0.857. The words are spam-heavy in this corpus, and the model has no notion of meaning.
- **Missed spam is written like a personal text.** Adult chat lures ("Hi its LUCY Hubby at meetins all day…") and short messages such as "ringtoneking 84484" lack the vocabulary of prize spam. Club ticket ads and a Burger King promotion read like ordinary chat and scored near zero.

The learned weights confirm it. The strongest spam terms are the language of premium-rate prize campaigns: `claim`, `prize`, `tone`, `guarante`, `ppm`, `rington`. The strongest ham terms are conversational: `later`, `lol`, `sure`, `sleep`. The top ham term, `ltgt`, is an artefact. It's the remains of an HTML-escaped `&lt;#&gt;` placeholder in the corpus.

<figure class="article-figure">
  <a href="{{ '/assets/images/ham-or-spam/08-top-terms.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the top spam and ham terms chart at full size">
    <img src="{{ '/assets/images/ham-or-spam/08-top-terms.png' | relative_url }}" alt="Top spam terms: claim, prize, tone, guarante, ppm, rington. Top ham terms: ltgt, lor, later, that, didnt, sure." width="1800" height="720" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 8 — The 12 terms with the largest log-odds toward each class in the final model. Terms are stemmed, so <code>guarante</code> is "guarantee". <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

That vocabulary is also the model's blind spot. I tested the phishing lure from the lesson, "Urgent! Your account has been compromised. Verify your details here: www.fakebank.com/verify". It scored **0.96**, which is correct but well below the near-certain 1.00 the prize messages got. The 2011 corpus is mostly ringtone and competition spam. Modern smishing (fake deliveries, bank alerts, MFA codes) uses a different vocabulary.

## Possible detection techniques in a SOC

For a security team, SMS phishing is now a delivery route for credential theft, and a model like this is one input to triage, not a gate. [MITRE ATT&CK Mobile T1660 Phishing][t1660]

| Use | How I'd apply it |
| --- | --- |
| **Triage score** | Rank user-reported texts by score so analysts see likely lures first. Show the top contributing tokens next to each verdict so the reason is visible. |
| **Combine signals** | Pair the text score with URL and domain reputation, sender type (short code, alphanumeric ID, new number) and link age. The model drops URLs during preprocessing, so URL analysis has to happen elsewhere. |
| **Retrain on current lures** | Add recent smishing reported in the organisation (delivery, bank, MFA and HR themes), fix the token pattern so `$` and `!` count, and re-tune `alpha`. Watch spam recall, not accuracy. |
| **Track false positives** | Log which ham messages get flagged. Words like "free" and "call" show how normal speech collides with spam vocabulary. |

For a manager, the takeaway is short. A cheap, transparent model can filter most bulk spam and explain each decision, but a headline accuracy figure tells you little when the threat is rare. Ask how much of the real threat was caught, what was missed, and how old the training data is. For this filter the answers are 89%, one in nine spam texts, and 2011.

## Notebook

[Download the Jupyter notebook]({{ '/assets/downloads/ham-or-spam/ham-or-spam-naive-bayes.ipynb' | relative_url }}) for the full workflow: download, preprocessing, tuning, holdout evaluation and every chart in this article. It downloads the dataset from UCI and needs `scikit-learn`, `nltk`, `pandas`, `matplotlib` and `seaborn`. The notebook saves the trained pipeline with `joblib` for reuse. Like pickle, loading a `.joblib` file can run code, so only load model files you created yourself or fully trust.

[uci]: https://archive.ics.uci.edu/dataset/228/sms+spam+collection
[paper]: https://dblp.org/rec/conf/doceng/AlmeidaHY11.html
[mnb]: https://scikit-learn.org/stable/modules/naive_bayes.html#multinomial-naive-bayes
[cv]: https://scikit-learn.org/stable/modules/generated/sklearn.feature_extraction.text.CountVectorizer.html
[t1660]: https://attack.mitre.org/techniques/T1660/
