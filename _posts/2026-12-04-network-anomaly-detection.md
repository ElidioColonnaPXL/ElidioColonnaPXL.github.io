---
layout: post
title: "Network Anomaly Detection : From Network Traffic to Intrusion Predictions"
description: "Follow a network connection through a Random Forest and see how a high test score can hide missed intrusions."
card_description: "A Random Forest reached 99.53% test accuracy and still classified half of the privilege-escalation examples as normal traffic."
date: 2026-12-04 00:00:00 +0100
category: "Detection engineering"
tags: [Machine Learning, Random Forest, NSL-KDD, Network Security, Detection Engineering]
permalink: /articles/network-anomaly-detection/
thumbnail: /assets/images/network-anomaly-detection/network-anomaly-cover.webp
thumbnail_alt: "Monochrome line illustration connecting network devices, three decision trees, and a magnifying glass with an alert symbol"
---

## How it works

The Random Forest reached **99.53% accuracy** on the test set. It also classified **12 of 24 privilege-escalation connections as Normal**. Only 11 received the correct class. Following one connection through a tree helped me understand the prediction. Looking at the errors by class changed how I evaluated the model.

I built the model with the labeled NSL-KDD data from Hack The Box Academy. Each tree asks a series of questions about a connection, such as how many bytes the source sent or how often recent connections used the same service. The forest combines the trees' predictions to choose one of five classes. That's **supervised intrusion classification**. The model learns from examples with a known class during training.

<figure class="article-figure">
  <a href="{{ '/assets/images/network-anomaly-detection/01-result-at-a-glance.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the accuracy and privilege recall chart at full size">
    <img src="{{ '/assets/images/network-anomaly-detection/01-result-at-a-glance.png' | relative_url }}" alt="Overall test accuracy was 99.53% and privilege-escalation recall was 45.8%." width="1425" height="456" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 1 — Accuracy counts correct predictions across all connections. Privilege recall measures how often the model correctly identified an actual privilege-escalation connection. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## The dataset

NSL-KDD is a benchmark derived from KDD Cup 1999. I used the combined `KDD+.txt` from the HTB exercise, which contains **148,517 connection records**. A row includes basic connection details such as protocol and bytes sent, content indicators such as failed logins, and summaries of recent traffic. The model's inputs are fields from those records. The target is a separate label. [NSL-KDD dataset][nsl-kdd] · [Tavallaee et al.][nsl-paper]

I grouped the raw labels into **Normal**, **Denial of Service (DoS)**, **Probe**, **Privilege (user-to-root)**, and **Access (remote-to-local)**. In my first notebook, two names in the mapping differed from the dataset. This sent 142 records to Normal through the fallback. The revised mapping explicitly assigns `httptunnel` and `xlock` to Access and raises an error for any label it can't map. I kept the exercise's intended Access grouping for `httptunnel`. Some published mappings use Privilege for that label. [Access mapping example][r2l-mapping] · [Privilege mapping example][u2r-mapping]

<figure class="article-figure">
  <a href="{{ '/assets/images/network-anomaly-detection/02-class-distribution.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the dataset class distribution at full size">
    <img src="{{ '/assets/images/network-anomaly-detection/02-class-distribution.png' | relative_url }}" alt="The dataset has 77,054 Normal, 53,387 DoS, 14,077 Probe, 119 Privilege, and 3,880 Access connections." width="1483" height="609" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 2 — Privilege accounts for 119 records, or 0.08% of the dataset. The horizontal axis uses a log scale. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

<figure class="article-figure">
  <a href="{{ '/assets/images/network-anomaly-detection/03-traffic-by-protocol.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the class mix by protocol chart at full size">
    <img src="{{ '/assets/images/network-anomaly-detection/03-traffic-by-protocol.png' | relative_url }}" alt="In this dataset, ICMP has a larger Probe share than TCP or UDP, while UDP has the largest Normal share." width="1485" height="567" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 3 — Each bar shows the class mix within one protocol. The totals beside the labels show how many records went into each bar. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## The technique

### Give the tree numeric inputs

One-hot encoding turns protocol and service into indicators such as `protocol_type_tcp` and `service_http`. The fitted encoder created 72 indicators, which I joined with 34 numeric fields. A decision tree can compare each numeric field with a threshold in its original units. The attack label and difficulty rating stay outside the model inputs. [scikit-learn OneHotEncoder documentation][encoder]

### Train the forest

I held out 20% for the test set and divided the rest into training and validation. Both splits were stratified to keep roughly the same class proportions. I used a scikit-learn pipeline so the encoder learned its categories from the training records. The pipeline then applied those same columns to validation and test records. [scikit-learn guidance on data leakage][leakage]

```python
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder

features = ColumnTransformer(
    [
        ("category", OneHotEncoder(handle_unknown="ignore"), ["protocol_type", "service"]),
        ("numeric", "passthrough", numeric_features),
    ],
    verbose_feature_names_out=False,
)

forest = RandomForestClassifier(n_estimators=100, random_state=1337)
model = make_pipeline(features, forest)
model.fit(train_X, train_y)
```

Each tree trains on a bootstrap sample drawn from the training set with replacement. When choosing a split, it considers a random subset of features and looks for a threshold that separates the labels. For a new connection, each tree follows its rules to a leaf and returns class probabilities. The forest averages those probabilities and predicts the class with the highest average. [scikit-learn RandomForestClassifier documentation][forest]

### Follow one connection

I took the first `neptune` record in the test split. It used TCP and the `imap4` service, with zero source and destination bytes. The table shows the first three decisions the record followed in one fitted tree.

| Feature | Value | Threshold | Branch |
| --- | ---: | ---: | --- |
| `same_srv_rate` | 0.06 | 0.495 | Left |
| `dst_host_same_srv_rate` | 0.05 | 0.005 | Right |
| `protocol_type_tcp` | 1 | 0.5 | Right |

The first split uses a recent-service statistic. The third uses the one-hot TCP indicator. The overall prediction from the forest was **DoS**, which matched the dataset label.

```python
example_id = test_X.index[traffic.loc[test_X.index, "attack"].eq("neptune")][0]
example = test_X.loc[[example_id]]
prediction = model.predict(example)[0]
probabilities = dict(zip(forest.classes_, model.predict_proba(example)[0]))
```

## The results

Of **29,704** held-out test records, the model correctly classified **29,563**. It reached **99.9% recall for DoS**, where there were 10,678 test examples. Privilege recall was **45.8%**, based on 24 examples. For a class that small, a few predictions can move the recall considerably.

<figure class="article-figure">
  <a href="{{ '/assets/images/network-anomaly-detection/04-test-recall.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open test recall by class at full size">
    <img src="{{ '/assets/images/network-anomaly-detection/04-test-recall.png' | relative_url }}" alt="Recall was 99.7% for Normal, 99.9% for DoS, 99.5% for Probe, 45.8% for Privilege, and 93.4% for Access." width="1481" height="609" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 4 — The denominator beside each bar shows how many actual examples of that class were in the test set. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

The confusion matrix shows where the missed records went. Read across each actual class row. Of the 24 Privilege records, 11 were identified correctly, 12 were predicted as Normal, and one was predicted as Access. Those 12 Normal predictions could bypass a SOC queue that only receives predictions for attack classes.

<figure class="article-figure">
  <a href="{{ '/assets/images/network-anomaly-detection/05-test-confusion-matrix.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the test confusion matrix at full size">
    <img src="{{ '/assets/images/network-anomaly-detection/05-test-confusion-matrix.png' | relative_url }}" alt="The Privilege row shows 12 records predicted Normal, 11 predicted Privilege, and one predicted Access." width="1499" height="890" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 5 — Each populated cell shows the share of its actual class and the raw record count. The diagonal shows correct predictions. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

The charts describe a random holdout from the lab's combined file. Evaluating with the official NSL-KDD partitions or with later captures from a live network would answer different questions. HTB's evaluation portal reported **99.77%** for my earlier lab model. The results here come from the revised local experiment. [Official NSL-KDD partitions][nsl-kdd]

## Possible detection techniques in a SOC

I would use a model score to prioritise review and keep the original events attached to each alert. Which evidence to pull depends on the behaviour the alert suggests.

| Signal to investigate | Evidence to correlate |
| --- | --- |
| **Probe or service discovery** | Look for a rise in distinct destinations or ports and failed connections from one source. Check whether the source is an approved scanner and correlate with endpoint process or socket events. |
| **Possible denial of service** | Compare connection rates and failures with the service's usual pattern. Check load balancer or application telemetry for user impact. |
| **Access or privilege activity** | Join the connection to authentication and endpoint events by host, account, and time. Review failed logins followed by a success, unusual administrative logons, or unexpected elevation events. |

Zeek's `conn.log` supplies fields such as protocol, service, duration, and traffic volumes. Recent-host statistics require aggregation over time. Authentication and endpoint events can supply evidence about activity on the host. For a live pilot, I'd build features from the sensors available in that network, retrain on local events, and test on a later period. [Zeek connection log][zeek] · [MITRE ATT&CK Network Service Discovery][discovery]

I would run the pilot in shadow mode first, with scores visible to reviewers and automated response disabled. I'd track alert volume, analyst-confirmed alerts, and missed known incidents by class. The lesson from the lab is to measure the detection goal directly. For privilege escalation, reading the Normal column told me more than the overall accuracy did.

## Notebook

[Download the Jupyter notebook]({{ '/assets/downloads/network-anomaly-detection/network-anomaly-detection.ipynb' | relative_url }}) for the full Python workflow and saved charts. To rerun it, use the `KDD+.txt` from the HTB exercise and the Python dependencies listed in the notebook.

[nsl-kdd]: https://www.unb.ca/cic/datasets/nsl.html
[nsl-paper]: https://doi.org/10.1109/CISDA.2009.5356528
[r2l-mapping]: https://pmc.ncbi.nlm.nih.gov/articles/PMC12196925/
[u2r-mapping]: https://doi.org/10.1177/1550147719883132
[encoder]: https://scikit-learn.org/stable/modules/generated/sklearn.preprocessing.OneHotEncoder.html
[leakage]: https://scikit-learn.org/stable/common_pitfalls.html#data-leakage
[forest]: https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html
[zeek]: https://docs.zeek.org/en/current/reference/logs/conn.html
[discovery]: https://attack.mitre.org/techniques/T1046/
