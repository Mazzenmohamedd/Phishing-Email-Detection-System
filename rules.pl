% ===============================================================
% Phishing Email Detection - Prolog rules
%
% This file is the single source of truth for the indicator weights,
% the reasons and the risk levels. The Python side (prolog_bridge.py)
% only sends indicator NAMES; it never decides a weight or a level.
%
% The names below must match what the Python analysers emit:
%   sender_analysis.analyze_sender_indicators
%       -> suspicious_sender, auth_failures
%   url_analysis.analyze_urls_indicators
%       -> url_uses_ip
%   attachment_content_analysis.analyze_attachments_and_content
%       -> dangerous_attachment, contains_urgency
% ===============================================================

% ---------------------------------------------------------------
% Indicator weights
% ---------------------------------------------------------------
indicator_weight(suspicious_sender, 2).
indicator_weight(auth_failures, 2).
indicator_weight(url_uses_ip, 3).
indicator_weight(dangerous_attachment, 3).
indicator_weight(contains_urgency, 1).

% ---------------------------------------------------------------
% Old names that are still accepted. indicator_alias(Old, Current).
% ---------------------------------------------------------------
indicator_alias(auth_failure, auth_failures).

% ---------------------------------------------------------------
% Risk levels. risk_threshold(Level, MinScore, MaxScore).
% The highest possible score is 11, so 999 means "and above".
% ---------------------------------------------------------------
risk_threshold(low, 0, 2).
risk_threshold(medium, 3, 5).
risk_threshold(high, 6, 999).

% ---------------------------------------------------------------
% Reasons (every indicator_weight must have one)
% ---------------------------------------------------------------
indicator_reason(suspicious_sender, 'The sender address is suspicious').
indicator_reason(auth_failures, 'Email authentication failed').
indicator_reason(url_uses_ip, 'The URL uses an IP address').
indicator_reason(dangerous_attachment, 'The email contains a dangerous attachment').
indicator_reason(contains_urgency, 'The email contains urgent language').

% ---------------------------------------------------------------
% Names
% ---------------------------------------------------------------
canonical_indicator(Name, Canonical) :-
    indicator_alias(Name, Canonical), !.
canonical_indicator(Name, Name).

% Replace old names, then sort/2 removes duplicates, so an indicator
% is counted only once even if it is passed twice.
normalize_indicators(Indicators, Unique) :-
    maplist(canonical_indicator, Indicators, Canonical),
    sort(Canonical, Unique).

known_indicator(Name) :-
    indicator_weight(Name, _).

% Names that rules.pl does not know. They add 0 to the score, but they
% are reported so a spelling mistake is never silent.
unknown_indicators([], []).
unknown_indicators([Name | Rest], Unknown) :-
    known_indicator(Name), !,
    unknown_indicators(Rest, Unknown).
unknown_indicators([Name | Rest], [Name | Unknown]) :-
    unknown_indicators(Rest, Unknown).

% ---------------------------------------------------------------
% Total score
% ---------------------------------------------------------------
indicator_score(Indicator, Weight) :-
    indicator_weight(Indicator, Weight), !.
indicator_score(_, 0).

total_score([], 0).
total_score([Indicator | Rest], Total) :-
    indicator_score(Indicator, Weight),
    total_score(Rest, RestScore),
    Total is Weight + RestScore.

% ---------------------------------------------------------------
% Risk level (low / medium / high)
% ---------------------------------------------------------------
risk_level(Score, Level) :-
    risk_threshold(Level, Min, Max),
    Score >= Min,
    Score =< Max, !.

% ---------------------------------------------------------------
% Details: [[Name, Weight, Reason], ...] for the known indicators
% ---------------------------------------------------------------
indicator_details([], []).
indicator_details([Name | Rest], [[Name, Weight, Reason] | Details]) :-
    indicator_weight(Name, Weight),
    indicator_reason(Name, Reason), !,
    indicator_details(Rest, Details).
indicator_details([_ | Rest], Details) :-
    indicator_details(Rest, Details).

% ---------------------------------------------------------------
% Entry points
% ---------------------------------------------------------------
analyze_email(Indicators, Score, Risk) :-
    normalize_indicators(Indicators, Unique),
    total_score(Unique, Score),
    risk_level(Score, Risk).

analyze_email_with_reasons(Indicators, Score, Risk, Reasons) :-
    analyze_email_full(Indicators, Score, Risk, Details, _),
    findall(Reason, member([_, _, Reason], Details), Reasons).

% Used by prolog_bridge.py
analyze_email_full(Indicators, Score, Risk, Details, Unknown) :-
    normalize_indicators(Indicators, Unique),
    total_score(Unique, Score),
    risk_level(Score, Risk),
    indicator_details(Unique, Details),
    unknown_indicators(Unique, Unknown).
