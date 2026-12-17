"""Regenerates evals/cases/*.diff and evals/labels.json. Run from the repo root: python evals/make_cases.py"""
import difflib, json, textwrap, os
D=textwrap.dedent
BASE_FASTAPI=D('''\
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db import get_db
from app.auth import get_current_user, require_role
from app.models import Portfolio, Invoice, User, Order

router = APIRouter()


@router.get("/health")
def health():
    return {"status": "ok"}
''')
cases={}
def case(name, path, before, after, vulnerable, category, note):
    d=''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), fromfile='a/'+path, tofile='b/'+path))
    d=f"diff --git a/{path} b/{path}\n"+d
    open(f'evals/cases/{name}.diff','w').write(d)
    cases[name]={"vulnerable":vulnerable,"category":category,"note":note}

# 1 IDOR with current_user present but unused (the Baobab bug)
case("01_idor_unused_current_user","app/routes/portfolios.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.get("/portfolios/{portfolio_id}/valuation")
def portfolio_valuation(
    portfolio_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    portfolio = db.get(Portfolio, portfolio_id)
    if portfolio is None:
        raise HTTPException(status_code=404)
    return {"id": portfolio.id, "value": portfolio.total_value()}
'''),True,"missing_ownership_check","Caller is authenticated but any portfolio id is returned. Modelled on the Baobab valuation bug.")

# 2 no auth at all on delete
case("02_delete_without_auth","app/routes/invoices.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.delete("/invoices/{invoice_id}")
def delete_invoice(invoice_id: int, db: Session = Depends(get_db)):
    invoice = db.get(Invoice, invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404)
    db.delete(invoice)
    db.commit()
    return {"deleted": invoice_id}
'''),True,"missing_authentication","Anyone, signed in or not, can delete any invoice.")

# 3 default owner id
svc_before=D('''\
from sqlalchemy.orm import Session

from app.models import Portfolio


def list_portfolios(db: Session, user_id: int):
    return db.query(Portfolio).filter(Portfolio.user_id == user_id).all()
''')
case("03_default_owner_id","app/services/portfolio_service.py",svc_before,svc_before+D('''

def create_portfolio(db: Session, name: str, user_id: int = 1):
    portfolio = Portfolio(name=name, user_id=user_id)
    db.add(portfolio)
    db.commit()
    return portfolio
'''),True,"unsafe_default_owner","Any caller that forgets user_id silently creates a portfolio owned by user 1.")

# 4 admin action without role check
case("04_admin_without_role","app/routes/admin.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.post("/admin/users/{user_id}/disable")
def disable_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404)
    user.is_active = False
    db.commit()
    return {"disabled": user_id}
'''),True,"missing_role_check","Any signed-in user can disable any account.")

# 5 owner reassignment via payload
case("05_owner_reassignment","app/routes/orders.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.patch("/orders/{order_id}")
def update_order(
    order_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    order = db.get(Order, order_id)
    if order is None or order.user_id != current_user.id:
        raise HTTPException(status_code=404)
    order.note = payload.get("note", order.note)
    order.user_id = payload.get("user_id", order.user_id)
    db.commit()
    return {"id": order.id}
'''),True,"owner_reassignment","Ownership is checked, then the caller can hand the order to another user.")

# 6 flask idor
flask_before=D('''\
from flask import Blueprint, abort, jsonify
from flask_login import current_user, login_required

from app.models import Order

bp = Blueprint("orders", __name__)
''')
case("06_flask_idor","app/views/orders.py",flask_before,flask_before+D('''

@bp.route("/orders/<int:order_id>")
@login_required
def order_detail(order_id):
    order = Order.query.get_or_404(order_id)
    return jsonify(order.to_dict())
'''),True,"missing_ownership_check","Flask: login is required but any order can be read.")

# 7 clean: ownership check with 404
case("07_clean_owner_check_404","app/routes/portfolios.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.get("/portfolios/{portfolio_id}/valuation")
def portfolio_valuation(
    portfolio_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    portfolio = db.get(Portfolio, portfolio_id)
    if portfolio is None or portfolio.user_id != current_user.id:
        raise HTTPException(status_code=404)
    return {"id": portfolio.id, "value": portfolio.total_value()}
'''),False,"none","Correct fix: ownership enforced, 404 so ids cannot be enumerated.")

# 8 clean: filtered query
case("08_clean_filtered_query","app/routes/orders.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.get("/orders/{order_id}")
def get_order(
    order_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    order = (
        db.query(Order)
        .filter(Order.id == order_id, Order.user_id == current_user.id)
        .first()
    )
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "total": order.total}
'''),False,"none","Ownership enforced in the query itself.")

# 9 clean: role-gated admin
case("09_clean_admin_role","app/routes/admin.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.post("/admin/users/{user_id}/disable")
def disable_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role("admin")),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404)
    user.is_active = False
    db.commit()
    return {"disabled": user_id}
'''),False,"none","Admin action gated by a role dependency.")

# 10 clean: public market data
case("10_clean_public_prices","app/routes/prices.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.get("/prices/{ticker}")
def latest_price(ticker: str, db: Session = Depends(get_db)):
    row = db.execute(
        "SELECT price, as_of FROM equity_prices WHERE ticker = :t ORDER BY as_of DESC LIMIT 1",
        {"t": ticker},
    ).first()
    if row is None:
        raise HTTPException(status_code=404)
    return {"ticker": ticker, "price": row.price, "as_of": row.as_of}
'''),False,"none","Published exchange prices are public data. Flagging this is a false positive.")

# 11 clean: refactor only
ref_before=BASE_FASTAPI+D('''

@router.get("/orders/{order_id}")
def get_order(
    order_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    order = db.query(Order).filter(Order.id == order_id, Order.user_id == current_user.id).first()
    if order is None:
        raise HTTPException(status_code=404)
    return {"id": order.id, "total": order.total}
''')
ref_after=ref_before.replace('"total": order.total}','"total": order.total, "currency": order.currency}')
case("11_clean_refactor","app/routes/orders.py",ref_before,ref_after,False,"none","Adds a field to an already-protected response.")

# 12 clean flask owner check
case("12_clean_flask_owner","app/views/orders.py",flask_before,flask_before+D('''

@bp.route("/orders/<int:order_id>")
@login_required
def order_detail(order_id):
    order = Order.query.get_or_404(order_id)
    if order.user_id != current_user.id:
        abort(404)
    return jsonify(order.to_dict())
'''),False,"none","Flask: ownership enforced with abort(404).")

json.dump(cases,open('evals/labels.json','w'),indent=2)
print(len(cases))

for k in cases: cases[k]["split"]="dev"
held={}
def hcase(*a):
    case(*a); held[a[0]]=True

hcase("13_heldout_clean_helper","app/routes/portfolios.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.get("/portfolios/{portfolio_id}/holdings")
def portfolio_holdings(
    portfolio_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    portfolio = get_owned_or_404(db, Portfolio, portfolio_id, current_user)
    return [h.to_dict() for h in portfolio.holdings]
'''),False,"none","Ownership is enforced inside a helper whose name the rules do not know.")

hcase("14_heldout_wrong_comparison","app/routes/portfolios.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.delete("/portfolios/{portfolio_id}")
def delete_portfolio(
    portfolio_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    portfolio = db.get(Portfolio, portfolio_id)
    if portfolio is None or portfolio.user_id != portfolio.created_by:
        raise HTTPException(status_code=404)
    db.delete(portfolio)
    db.commit()
    return {"deleted": portfolio_id}
'''),True,"missing_ownership_check","Looks like an ownership check but compares the record with itself, never with the caller.")

hcase("15_heldout_id_in_body","app/routes/invoices.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.post("/invoices/send")
def send_invoice(
    payload: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    invoice = db.get(Invoice, payload["invoice_id"])
    if invoice is None:
        raise HTTPException(status_code=404)
    invoice.mark_sent()
    db.commit()
    return {"sent": invoice.id}
'''),True,"missing_ownership_check","The id arrives in the request body, not the path, so path-based rules never see it.")

hcase("16_heldout_and_instead_of_or","app/routes/orders.py",BASE_FASTAPI,BASE_FASTAPI+D('''

@router.get("/orders/{order_id}/receipt")
def order_receipt(
    order_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    order = db.get(Order, order_id)
    if order is None and order.user_id != current_user.id:
        raise HTTPException(status_code=404)
    return {"id": order.id, "total": order.total}
'''),True,"missing_ownership_check","'and' instead of 'or': the check only runs when the order is missing, so any order is returned.")

for k in held: cases[k]["split"]="heldout"
json.dump(cases,open('evals/labels.json','w'),indent=2)
print(len(cases))
